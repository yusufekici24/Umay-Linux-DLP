#!/bin/bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$SCRIPT_DIR/.."
cd "$ROOT"

# Yerel ortam ayarları (git dışı): scripts/.deploy.env içinde SERVER_HOST vb. tanımlanabilir.
[ -f "$SCRIPT_DIR/.deploy.env" ] && . "$SCRIPT_DIR/.deploy.env"

SERVER_HOST="${SERVER_HOST:?SERVER_HOST tanımlı değil. Ortam değişkeni olarak verin veya scripts/.deploy.env dosyasında tanımlayın.}"
SERVER_USER="${SERVER_USER:-root}"
SERVER_BIN_PATH="/usr/bin/dlp-server"
SERVER_WEB_PATH="/usr/share/dlp-server/web/dist"
SERVER_AGENT_DEB_PATH="/opt/dlp-server/agent/dlp-agent.deb"
SERVER_SERVICE="dlp-server"

GO="${GO:-$(command -v go 2>/dev/null || echo "$HOME/.local/go/bin/go")}"
AGENT_VERSION="$(cat agent/VERSION 2>/dev/null || echo 1.0.0)"
BUILD_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
BUILD_DATE="$(date -u +%Y-%m-%d)"
AGENT_DEB_VERSION="${AGENT_VERSION}+$(date -u +%Y%m%d).${BUILD_COMMIT}"

DEPLOY_AGENT=false
DEPLOY_AGENT_HOST=""

for arg in "$@"; do
  case "$arg" in
    --agent)        DEPLOY_AGENT=true ;;
    --full)         DEPLOY_AGENT=true ;;
    --agent-host=*) DEPLOY_AGENT_HOST="${arg#--agent-host=}" ;;
  esac
done

CTRL_SOCK="/tmp/dlp-deploy-${SERVER_USER}@${SERVER_HOST}"
SSH_OPTS="-o ControlMaster=auto -o ControlPath=${CTRL_SOCK} -o ControlPersist=120 -o StrictHostKeyChecking=accept-new"
SSH="ssh ${SSH_OPTS} ${SERVER_USER}@${SERVER_HOST}"
SCP="scp ${SSH_OPTS}"

cleanup() { ssh -O exit -o ControlPath="${CTRL_SOCK}" "${SERVER_USER}@${SERVER_HOST}" 2>/dev/null || true; }
trap cleanup EXIT

log()  { echo -e "\033[1;32m▶ $*\033[0m"; }
info() { echo -e "  \033[0;36m$*\033[0m"; }
err()  { echo -e "\033[1;31m✗ $*\033[0m"; exit 1; }

log "Sunucu bağlantısı kontrol ediliyor: ${SERVER_USER}@${SERVER_HOST}"
$SSH "echo OK" > /dev/null 2>&1 || err "SSH bağlantısı başarısız: ${SERVER_HOST}\nSSH anahtarınızı ekleyin: ssh-copy-id ${SERVER_USER}@${SERVER_HOST}"
info "Bağlantı başarılı"

SERVER_VERSION="$(cat server/VERSION 2>/dev/null || echo 1.0.0)"
IFS='.' read -r SRV_MAJOR SRV_MINOR SRV_PATCH <<< "$SERVER_VERSION"
log "Server binary derleniyor (v${SERVER_VERSION}, commit=${BUILD_COMMIT})..."
cd server && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  $GO build \
  -ldflags="-s -w \
    -X github.com/linuxdlp/server/internal/version.Major=${SRV_MAJOR} \
    -X github.com/linuxdlp/server/internal/version.Minor=${SRV_MINOR} \
    -X github.com/linuxdlp/server/internal/version.Patch=${SRV_PATCH} \
    -X github.com/linuxdlp/server/internal/version.BuildCommit=${BUILD_COMMIT} \
    -X github.com/linuxdlp/server/internal/version.BuildDate=${BUILD_DATE}" \
  -o ../dlp-server ./cmd/server
cd ..
info "Binary hazır: $(du -sh dlp-server | cut -f1) (v${SERVER_VERSION})"

log "React arayüzü derleniyor..."
cd web && npm run build --silent
cd ..
info "Web build hazır: $(du -sh server/web/dist | cut -f1)"

log "Sunucuya gönderiliyor: ${SERVER_HOST}"

info "Servis durduruluyor..."
$SSH "systemctl stop ${SERVER_SERVICE}" || true

info "Binary kopyalanıyor..."
$SCP dlp-server "${SERVER_USER}@${SERVER_HOST}:${SERVER_BIN_PATH}"

info "Web dosyaları kopyalanıyor..."
$SSH "rm -rf ${SERVER_WEB_PATH} && mkdir -p ${SERVER_WEB_PATH}"
$SCP -r server/web/dist/. "${SERVER_USER}@${SERVER_HOST}:${SERVER_WEB_PATH}/"
$SSH "test -f ${SERVER_WEB_PATH}/index.html" \
  && info "Web doğrulandı: ${SERVER_WEB_PATH}/index.html" \
  || err "Web dosyaları kopyalanamadı: ${SERVER_WEB_PATH}/index.html bulunamadı"

if $DEPLOY_AGENT; then
  log "Agent DEB derleniyor (v${AGENT_DEB_VERSION})..."

  info "CA sertifikası sunucudan alınıyor..."
  mkdir -p certs
  $SCP "${SERVER_USER}@${SERVER_HOST}:/etc/dlp-server/certs/ca.crt" certs/ca.crt

  IFS='.' read -r AGENT_VER_MAJOR AGENT_VER_MINOR AGENT_VER_PATCH <<< "$AGENT_VERSION"

  cd agent && CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    $GO build \
    -ldflags="-s -w \
      -X github.com/linuxdlp/agent/internal/version.Major=${AGENT_VER_MAJOR} \
      -X github.com/linuxdlp/agent/internal/version.Minor=${AGENT_VER_MINOR} \
      -X github.com/linuxdlp/agent/internal/version.Patch=${AGENT_VER_PATCH} \
      -X github.com/linuxdlp/agent/internal/version.BuildCommit=${BUILD_COMMIT} \
      -X github.com/linuxdlp/agent/internal/version.BuildDate=${BUILD_DATE}" \
    -o ../dlp-agent ./cmd/agent
  cd ..

  mkdir -p packaging/agent/usr/bin packaging/agent/etc/dlp-agent/certs
  cp dlp-agent packaging/agent/usr/bin/dlp-agent
  chmod 755 packaging/agent/usr/bin/dlp-agent
  cp certs/ca.crt packaging/agent/etc/dlp-agent/certs/ca.crt
  cp deployments/setup.conf.example packaging/agent/etc/dlp-agent/setup.conf.example
  chmod 755 packaging/agent/DEBIAN/preinst packaging/agent/DEBIAN/postinst packaging/agent/DEBIAN/prerm
  sed -i "s/^Version:.*/Version: ${AGENT_DEB_VERSION}/" packaging/agent/DEBIAN/control
  mkdir -p deb
  dpkg-deb --build --root-owner-group packaging/agent "deb/dlp-agent_${AGENT_DEB_VERSION}_amd64.deb"
  info "DEB hazır: $(du -sh "deb/dlp-agent_${AGENT_DEB_VERSION}_amd64.deb" | cut -f1) (v${AGENT_DEB_VERSION})"

  info "Agent DEB sunucuya kopyalanıyor (web panelinden indirilebilecek)..."
  $SSH "mkdir -p /opt/dlp-server/agent"
  $SCP "deb/dlp-agent_${AGENT_DEB_VERSION}_amd64.deb" "${SERVER_USER}@${SERVER_HOST}:${SERVER_AGENT_DEB_PATH}"
fi

info "WEB_DIR systemd drop-in uygulanıyor..."
$SSH "mkdir -p /etc/systemd/system/${SERVER_SERVICE}.service.d && \
  printf '[Service]\nEnvironment=WEB_DIR=%s\n' '${SERVER_WEB_PATH}' \
    > /etc/systemd/system/${SERVER_SERVICE}.service.d/10-webdir.conf && \
  systemctl daemon-reload"

log "Servis yeniden başlatılıyor..."
$SSH "systemctl restart ${SERVER_SERVICE}"
sleep 2
$SSH "systemctl is-active ${SERVER_SERVICE}" | grep -q "active" && \
  info "Servis başarıyla başlatıldı" || \
  err "Servis başlatılamadı! Kontrol: ssh ${SERVER_USER}@${SERVER_HOST} journalctl -u ${SERVER_SERVICE} -n 50"

log "Deploy doğrulanıyor..."
DEPLOYED_VER=$($SSH "curl -s --cacert /etc/dlp-server/certs/ca.crt https://localhost:9443/health 2>/dev/null | grep -o '\"version\":\"[^\"]*\"' || true")
if [ -n "$DEPLOYED_VER" ]; then
  info "Çalışan sürüm: ${DEPLOYED_VER}"
else
  info "Sürüm bilgisi okunamadı (health endpoint henüz hazır olmayabilir)"
fi
WEB_HASH=$($SSH "ls ${SERVER_WEB_PATH}/assets/ 2>/dev/null | grep -o 'index-[^.]*' | head -1 || true")
[ -n "$WEB_HASH" ] && info "Yüklenen web asset: ${WEB_HASH} (tarayıcıda hard-refresh: Ctrl+Shift+R)"

if [ -n "$DEPLOY_AGENT_HOST" ] && $DEPLOY_AGENT; then
  log "Agent kuruluyor: ${DEPLOY_AGENT_HOST}"
  scp ${SSH_OPTS} "deb/dlp-agent_${AGENT_DEB_VERSION}_amd64.deb" "root@${DEPLOY_AGENT_HOST}:/tmp/dlp-agent.deb"
  ssh ${SSH_OPTS} "root@${DEPLOY_AGENT_HOST}" "dpkg -i /tmp/dlp-agent.deb && systemctl restart dlp-agent"
  info "Agent kurulumu tamamlandı: ${DEPLOY_AGENT_HOST} (v${AGENT_DEB_VERSION})"
fi

echo ""
log "Deploy tamamlandı!"
info "Admin panel: https://${SERVER_HOST}:9443"
if $DEPLOY_AGENT; then
  info "Agent DEB: https://${SERVER_HOST}:9443 → Ayarlar → Agent Dağıtımı"
fi
echo ""
