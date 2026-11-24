#!/bin/bash

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'
log()  { echo -e "${GREEN}[+]${NC} $*"; }
info() { echo -e "${BLUE}[i]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
ok()   { echo -e "${GREEN}[✓]${NC} $*"; }
die()  { echo -e "${RED}[✗]${NC} $*"; exit 1; }
step() { echo -e "\n${CYAN}━━━ $* ${NC}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
GO_VERSION="1.23.4"
REMOTE_DIR=""   # uzakta mktemp -d ile (0700) oluşturulur
LOCAL_TMP="$(mktemp -d)"
trap 'rm -rf "$LOCAL_TMP"' EXIT

echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║     LinuxDLP Server — Uzak Sunucu Deploy         ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════╝${NC}"
echo ""

echo -e "  Deploy türü seçin:"
echo -e "  ${CYAN}1)${NC} İlk kurulum  — PostgreSQL, Redis, OpenSearch, sertifikalar, servis"
echo -e "  ${CYAN}2)${NC} Güncelleme   — Sadece binary güncelle, servisi yeniden başlat"
echo ""
read -r -p "  Seçim (1/2): " DEPLOY_MODE
echo ""

[[ "$DEPLOY_MODE" != "1" && "$DEPLOY_MODE" != "2" ]] && die "Geçersiz seçim: 1 veya 2 girin"

read -r -p "  Sunucu IP / Hostname : " REMOTE_IP
read -r -p "  SSH Kullanıcı Adı   : " REMOTE_USER
# Not: tercihen SSH anahtarı kullanın (ssh-copy-id); parola yalnızca ssh/sudo içindir.
read -r -s -p "  SSH Şifresi         : " REMOTE_PASS
echo ""
echo ""

[[ -z "${REMOTE_IP:-}"   ]] && die "IP boş olamaz"
[[ -z "${REMOTE_USER:-}" ]] && die "Kullanıcı adı boş olamaz"
[[ -z "${REMOTE_PASS:-}" ]] && die "Şifre boş olamaz"

if ! command -v sshpass &>/dev/null; then
    warn "sshpass bulunamadı, kuruluyor..."
    sudo apt-get install -y -qq sshpass || die "sshpass kurulamadı"
    ok "sshpass kuruldu"
fi

# İlk bağlantıda host anahtarı kaydedilir (TOFU), sonra değişirse bağlantı reddedilir.
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$HOME/.ssh/known_hosts" -o ConnectTimeout=15)
# sshpass -e: parola ortam değişkeninden okunur (komut satırında/ps'te görünmez).
_SSH() { SSHPASS="$REMOTE_PASS" sshpass -e ssh "${SSH_OPTS[@]}" "$REMOTE_USER@$REMOTE_IP" "$@"; }
_SCP() { SSHPASS="$REMOTE_PASS" sshpass -e scp -r "${SSH_OPTS[@]}" "$@"; }

step "SSH Bağlantısı"
_SSH "echo ok" > /dev/null || die "Bağlantı başarısız — IP, kullanıcı adı veya şifre hatalı"
ok "Bağlantı başarılı: $REMOTE_USER@$REMOTE_IP"

step "Dosya Transferi"
log "Uzak dizin hazırlanıyor..."
REMOTE_DIR=$(_SSH "mktemp -d /tmp/linuxdlp-deploy.XXXXXX") || die "Uzak geçici dizin oluşturulamadı"
[[ "$REMOTE_DIR" == /tmp/linuxdlp-deploy.* ]] || die "Beklenmeyen uzak dizin: $REMOTE_DIR"

log "server/ kaynak kodu gönderiliyor..."
_SCP "$PROJECT_DIR/server" "$REMOTE_USER@$REMOTE_IP:$REMOTE_DIR/"

if [ "$DEPLOY_MODE" = "1" ]; then
    log "install-server.sh gönderiliyor..."
    _SCP "$PROJECT_DIR/scripts/install-server.sh" "$REMOTE_USER@$REMOTE_IP:$REMOTE_DIR/"
fi

ok "Dosyalar aktarıldı"

cat > "$LOCAL_TMP/dlp_remote_setup.sh" << 'REMOTE_SCRIPT'
#!/bin/bash
set -euo pipefail

DEPLOY_MODE="$1"
GO_VERSION="$2"
REMOTE_DIR="$3"
# sudo parolası argv'de (ps) görünmesin diye stdin'den okunur
IFS= read -r SUDO_PASS

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[+]${NC} $*"; }
ok()   { echo -e "${GREEN}[✓]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
die()  { echo -e "${RED}[✗]${NC} $*"; exit 1; }
_sudo() { echo "$SUDO_PASS" | sudo -S "$@" 2>/dev/null; }

export PATH=$PATH:/usr/local/go/bin

# ── Go kurulumu ───────────────────────────────────────────
if ! command -v go &>/dev/null; then
    log "Go ${GO_VERSION} kuruluyor..."
    cd /tmp
    wget -q --show-progress \
        "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" \
        -O go.tar.gz
    _sudo tar -C /usr/local -xzf go.tar.gz
    rm go.tar.gz
    echo 'export PATH=$PATH:/usr/local/go/bin' | _sudo tee /etc/profile.d/go.sh > /dev/null
    ok "Go kuruldu: $(go version)"
else
    ok "Go mevcut: $(go version)"
fi

# ── web/dist hazırla ──────────────────────────────────────
if [ -d "$REMOTE_DIR/server/web/dist" ]; then
    mkdir -p "$REMOTE_DIR/web"
    cp -r "$REMOTE_DIR/server/web/dist" "$REMOTE_DIR/web/"
    ok "web/dist hazır"
fi

# ── Derleme ───────────────────────────────────────────────
log "dlp-server derleniyor..."
cd "$REMOTE_DIR/server"
go mod tidy -e 2>/dev/null || go mod tidy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o "$REMOTE_DIR/dlp-server" ./cmd/server
ok "Derleme tamamlandı: $(du -sh "$REMOTE_DIR/dlp-server" | cut -f1) binary"

# ── İlk kurulum ───────────────────────────────────────────
if [ "$DEPLOY_MODE" = "1" ]; then
    log "install-server.sh çalıştırılıyor (tam kurulum)..."
    chmod +x "$REMOTE_DIR/install-server.sh"
    # --fresh ASLA geçirilmez: yeniden çalıştırma mevcut DB/CA/config.env'i korur.
    _sudo bash "$REMOTE_DIR/install-server.sh"
    ok "Tam kurulum tamamlandı"
fi

# ── Güncelleme ────────────────────────────────────────────
if [ "$DEPLOY_MODE" = "2" ]; then
    log "Binary güncelleniyor..."
    _sudo systemctl stop dlp-server 2>/dev/null || true
    _sudo install -m 755 "$REMOTE_DIR/dlp-server" /usr/bin/dlp-server

    # web/dist güncelle
    if [ -d "$REMOTE_DIR/web/dist" ]; then
        _sudo mkdir -p /usr/share/dlp-server/web
        _sudo cp -r "$REMOTE_DIR/web/dist" /usr/share/dlp-server/web/
        ok "web/dist güncellendi"
    fi

    # Redis şifresini config.env ile senkronize et
    if [ -f /etc/dlp-server/config.env ]; then
        REDIS_PASS=$(sudo grep ^REDIS_PASSWORD /etc/dlp-server/config.env | cut -d= -f2)
        if [ -n "$REDIS_PASS" ]; then
            _sudo sed -i '/requirepass/d' /etc/redis/redis.conf
            echo "requirepass $REDIS_PASS" | _sudo tee -a /etc/redis/redis.conf > /dev/null
            _sudo systemctl restart redis-server
            ok "Redis şifresi senkronize edildi"
        fi
    fi

    log "dlp-server başlatılıyor..."
    _sudo systemctl start dlp-server
    ok "Güncelleme tamamlandı"
fi

# ── Temizlik ──────────────────────────────────────────────
_sudo rm -rf "$REMOTE_DIR"
REMOTE_SCRIPT

_SCP "$LOCAL_TMP/dlp_remote_setup.sh" "$REMOTE_USER@$REMOTE_IP:$REMOTE_DIR/dlp_remote_setup.sh"

step "Uzak Sunucuda Derleme ve Kurulum"
info "Bu işlem birkaç dakika sürebilir..."
echo ""

printf '%s\n' "$REMOTE_PASS" | _SSH "bash '$REMOTE_DIR/dlp_remote_setup.sh' '$DEPLOY_MODE' '$GO_VERSION' '$REMOTE_DIR'"

step "Servis Kontrolü"
sleep 4

SERVICE_STATUS=$(_SSH "systemctl is-active dlp-server 2>/dev/null || echo inactive")
if [ "$SERVICE_STATUS" = "active" ]; then
    ok "dlp-server servisi ÇALIŞIYOR"
else
    warn "Servis durumu: $SERVICE_STATUS"
    echo ""
    _SSH "sudo journalctl -u dlp-server -n 20 --no-pager 2>/dev/null" || true
    echo ""
fi

if [ "$DEPLOY_MODE" = "1" ]; then
    step "Admin Girişi"
    echo ""
    ADMIN_LOG=$(_SSH "sudo journalctl -u dlp-server -n 200 --no-pager 2>/dev/null | grep -A6 'İLK KURULUM' | head -20" 2>/dev/null || echo "")

    if [ -n "$ADMIN_LOG" ]; then
        echo -e "${GREEN}$ADMIN_LOG${NC}"
    else
        ADMIN_PASS=$(_SSH "sudo journalctl -u dlp-server --no-pager 2>/dev/null | grep 'Şifre' | tail -1 | awk '{print \$NF}'" 2>/dev/null || echo "")
        if [ -z "$ADMIN_PASS" ]; then
            warn "Admin şifresi log'da bulunamadı."
            warn "Şifreyi görmek için:"
            echo "  ssh $REMOTE_USER@$REMOTE_IP"
            echo "  sudo journalctl -u dlp-server --no-pager | grep -A8 'İLK KURULUM'"
        fi
    fi
fi

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════════╗${NC}"
if [ "$DEPLOY_MODE" = "1" ]; then
echo -e "${GREEN}║          İlk Kurulum Başarıyla Tamamlandı!               ║${NC}"
else
echo -e "${GREEN}║           Güncelleme Başarıyla Tamamlandı!               ║${NC}"
fi
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
printf "${GREEN}║${NC}  Admin Panel   : https://%-33s${GREEN}║${NC}\n" "$REMOTE_IP:9443"
printf "${GREEN}║${NC}  Agent API     : https://%-33s${GREEN}║${NC}\n" "$REMOTE_IP:8443  (mTLS)"
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
if [ "$DEPLOY_MODE" = "1" ]; then
echo -e "${GREEN}║${NC}  Admin şifresi yukarıda gösterildi.                   ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  Göremediyseniz:                                      ${GREEN}║${NC}"
printf "${GREEN}║${NC}    ssh %-50s${GREEN}║${NC}\n" "$REMOTE_USER@$REMOTE_IP"
echo -e "${GREEN}║${NC}    sudo journalctl -u dlp-server | grep -A8 KURULUM   ${GREEN}║${NC}"
fi
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║${NC}  Yeni agent sertifikası:                              ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}    sudo dlp-new-agent-cert <hostname>                 ${GREEN}║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
