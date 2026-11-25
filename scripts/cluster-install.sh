#!/bin/bash
#
# LinuxDLP — Çok-Node İnteraktif İlk Kurulum
# ------------------------------------------------------------------
# 1-4 düğümlü kurulumu otonom yapar:
#   * app düğümü     : dlp-server + PostgreSQL + Redis + web panel
#   * worker düğümü  : OpenSearch cluster düğümü (TLS'li, node sertifikalı)
#   * app+worker     : aynı makine hem yönetim hem OpenSearch
#
# Her düğümün IP'si, SSH kullanıcısı ve rolü tek tek sorulur (zenity varsa GUI,
# yoksa terminal). OpenSearch cluster sertifikaları hatasız (PKCS#8) üretilir.
#
# Kullanım:  bash scripts/cluster-install.sh
# Gereksinim: kontrol makinesinde openssl, ssh, scp (parola için sshpass);
#             hedef düğümlerde Debian/Ubuntu + sudo yetkili SSH kullanıcısı.
# ==================================================================

set -uo pipefail

# ---- Görsel/log yardımcıları --------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log()   { echo -e "${GREEN}[+]${NC} $*"; }
info()  { echo -e "${BLUE}[i]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; exit 1; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }
step()  { echo ""; echo -e "${BLUE}━━━ $* ━━━${NC}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
WORKDIR="$(mktemp -d /tmp/dlp-cluster.XXXXXX)"
CERTDIR="$WORKDIR/certs"
mkdir -p "$CERTDIR"
trap 'rm -rf "$WORKDIR"' EXIT

OPENSEARCH_VERSION="2.13.0"
CLUSTER_NAME="linuxdlp-cluster"
# İlk bağlantıda host anahtarı kaydedilir (TOFU, ~/.ssh/known_hosts); sonradan değişirse bağlantı reddedilir.
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$HOME/.ssh/known_hosts" -o ConnectTimeout=15)

# ---- zenity / CLI soru yardımcıları -------------------------------
USE_ZENITY=0
if [ -n "${DISPLAY:-}" ] && command -v zenity >/dev/null 2>&1; then
    USE_ZENITY=1
fi

ask_text() { # ask_text "soru" "varsayılan"
    local prompt="$1" def="${2:-}" val
    if [ "$USE_ZENITY" = 1 ]; then
        val=$(zenity --entry --title="LinuxDLP Kurulum" --text="$prompt" --entry-text="$def" 2>/dev/null) || error "Kurulum iptal edildi"
    else
        read -r -p "$prompt [${def}]: " val
        val="${val:-$def}"
    fi
    echo "$val"
}

ask_password() { # ask_password "soru"
    local prompt="$1" val
    if [ "$USE_ZENITY" = 1 ]; then
        val=$(zenity --password --title="LinuxDLP — $prompt" 2>/dev/null) || error "Kurulum iptal edildi"
    else
        read -r -s -p "$prompt: " val; echo "" >&2
    fi
    echo "$val"
}

ask_choice() { # ask_choice "soru" "varsayılan_index" opt1 opt2 ...
    local prompt="$1" defidx="$2"; shift 2
    local opts=("$@") val i
    if [ "$USE_ZENITY" = 1 ]; then
        val=$(zenity --list --title="LinuxDLP Kurulum" --text="$prompt" \
              --column="Seçim" "${opts[@]}" --height=260 2>/dev/null) || error "Kurulum iptal edildi"
        [ -z "$val" ] && val="${opts[$defidx]}"
    else
        echo "$prompt" >&2
        for i in "${!opts[@]}"; do echo "   $((i+1))) ${opts[$i]}" >&2; done
        local sel; read -r -p "Seçim [$((defidx+1))]: " sel
        sel="${sel:-$((defidx+1))}"
        val="${opts[$((sel-1))]:-${opts[$defidx]}}"
    fi
    echo "$val"
}

ask_number() { # ask_number "soru" min max def
    local prompt="$1" min="$2" max="$3" def="$4" val
    while true; do
        val=$(ask_text "$prompt ($min-$max)" "$def")
        if [[ "$val" =~ ^[0-9]+$ ]] && [ "$val" -ge "$min" ] && [ "$val" -le "$max" ]; then
            echo "$val"; return
        fi
        warn "Geçersiz değer: $val"
    done
}

# ---- Önkoşullar ---------------------------------------------------
command -v openssl >/dev/null 2>&1 || error "openssl gerekli (apt install openssl)"
command -v ssh     >/dev/null 2>&1 || error "ssh gerekli"
command -v scp     >/dev/null 2>&1 || error "scp gerekli"

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║      LinuxDLP — Çok-Node Cluster Kurulumu          ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════╝${NC}"
[ "$USE_ZENITY" = 1 ] && info "GUI modu (zenity) etkin" || info "Terminal modu (zenity bulunamadı)"

# ==================================================================
# 1) Düğüm sayısı ve rolleri
# ==================================================================
step "1/6  Topoloji"

NODE_COUNT=$(ask_number "Kaç sunucu (node) kurulacak?" 1 4 1)
info "Düğüm sayısı: $NODE_COUNT"

declare -a NODE_IP NODE_USER NODE_PASS NODE_ROLE NODE_NAME

USE_PASS=0
AUTH=$(ask_choice "SSH kimlik doğrulama yöntemi?" 0 "SSH anahtarı (önerilen)" "Parola (sshpass)")
if [[ "$AUTH" == Parola* ]]; then
    USE_PASS=1
    command -v sshpass >/dev/null 2>&1 || error "Parola modu için sshpass gerekli (apt install sshpass)"
fi

APP_COUNT=0
for ((i=0; i<NODE_COUNT; i++)); do
    n=$((i+1))
    echo ""
    info "── Düğüm $n bilgileri ──"
    NODE_IP[$i]=$(ask_text "Düğüm $n IP adresi" "")
    [ -z "${NODE_IP[$i]}" ] && error "IP boş olamaz"
    NODE_USER[$i]=$(ask_text "Düğüm $n SSH kullanıcısı" "root")
    if [ "$USE_PASS" = 1 ]; then
        NODE_PASS[$i]=$(ask_password "Düğüm $n (${NODE_IP[$i]}) SSH/sudo parolası")
    else
        NODE_PASS[$i]=""
    fi

    if [ "$NODE_COUNT" -eq 1 ]; then
        NODE_ROLE[$i]="app+worker"
    else
        role_default=1   # ilk düğüm app önerilir
        [ "$i" -eq 0 ] && role_default=0
        NODE_ROLE[$i]=$(ask_choice "Düğüm $n rolü?" "$role_default" \
            "app (yönetim: dlp-server+PostgreSQL+Redis)" \
            "worker (OpenSearch)" \
            "app+worker (her ikisi)")
        # Etiketi sadeleştir
        case "${NODE_ROLE[$i]}" in
            app\ *)        NODE_ROLE[$i]="app" ;;
            worker\ *)     NODE_ROLE[$i]="worker" ;;
            app+worker*)   NODE_ROLE[$i]="app+worker" ;;
        esac
    fi
    NODE_NAME[$i]="node$n"
    [[ "${NODE_ROLE[$i]}" == app* ]] && APP_COUNT=$((APP_COUNT+1))
    ok "Düğüm $n: ${NODE_IP[$i]} (${NODE_USER[$i]}) → rol: ${NODE_ROLE[$i]}"
done

[ "$APP_COUNT" -eq 0 ] && error "En az bir 'app' veya 'app+worker' düğümü gerekli"
[ "$APP_COUNT" -gt 1 ] && error "Yalnızca bir app düğümü olmalı (PostgreSQL tekil birincildir). app=$APP_COUNT"

# OpenSearch düğümleri (worker + app+worker)
declare -a OS_IDX
for ((i=0; i<NODE_COUNT; i++)); do
    [[ "${NODE_ROLE[$i]}" == *worker* ]] && OS_IDX+=("$i")
done
OS_NODE_COUNT=${#OS_IDX[@]}

# app düğüm indeksi
APP_IDX=-1
for ((i=0; i<NODE_COUNT; i++)); do
    [[ "${NODE_ROLE[$i]}" == app* ]] && APP_IDX=$i
done

# Parolalar (otomatik üret)
rand_pass() { openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 24; }
# OpenSearch admin parolası karmaşıklık kuralına uymalı (2.12+)
OS_ADMIN_PASS="Dlp$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)!9Z"

# ==================================================================
# 2) Onay
# ==================================================================
step "2/6  Özet ve onay"
echo "  Cluster adı     : $CLUSTER_NAME"
echo "  OpenSearch sürüm: $OPENSEARCH_VERSION"
echo "  OpenSearch düğüm: $OS_NODE_COUNT adet"
for ((i=0; i<NODE_COUNT; i++)); do
    echo "   - ${NODE_NAME[$i]}  ${NODE_IP[$i]}  (${NODE_USER[$i]})  rol=${NODE_ROLE[$i]}"
done
echo ""
CONFIRM=$(ask_choice "Kuruluma başlansın mı?" 0 "Evet, kur" "Hayır, iptal")
[[ "$CONFIRM" == Evet* ]] || error "Kullanıcı iptal etti"

# ---- SSH/SCP yardımcıları -----------------------------------------
node_target() { echo "${NODE_USER[$1]}@${NODE_IP[$1]}"; }

# ssh/scp sarmalayıcıları: parola sshpass -e ile (ps'te görünmez).
_ssh() { # _ssh <idx> <uzak komut>  (stdin uzak komuta iletilir)
    local idx="$1"; shift
    if [ "$USE_PASS" = 1 ]; then
        SSHPASS="${NODE_PASS[$idx]}" sshpass -e ssh "${SSH_OPTS[@]}" "$(node_target "$idx")" "$@"
    else
        ssh "${SSH_OPTS[@]}" "$(node_target "$idx")" "$@"
    fi
}

# Uzak komutu bağlanan kullanıcıyla (sudo'suz) çalıştır.
node_run_user() { # node_run_user <idx> <komut>
    _ssh "$1" "$2"
}

# Uzak komutu sudo ile çalıştır. Kök değilse parola sudo'ya stdin'den verilir
# (uzak komut satırında/ps'te görünmez).
node_run() { # node_run <idx> <komut...>
    local idx="$1"; shift
    local cmd="$*"
    if [ "${NODE_USER[$idx]}" = "root" ]; then
        _ssh "$idx" "bash -c $(printf '%q' "$cmd")"
    else
        printf '%s\n' "${NODE_PASS[$idx]}" | _ssh "$idx" "sudo -S -p '' bash -c $(printf '%q' "$cmd")"
    fi
}

node_push() { # node_push <idx> <yerel> <uzak_hedef_dizin>
    local idx="$1" src="$2" dst="$3"
    local tgt; tgt="$(node_target "$idx")"
    if [ "$USE_PASS" = 1 ]; then
        SSHPASS="${NODE_PASS[$idx]}" sshpass -e scp "${SSH_OPTS[@]}" -r "$src" "$tgt:$dst"
    else
        scp "${SSH_OPTS[@]}" -r "$src" "$tgt:$dst"
    fi
}

# ==================================================================
# 3) OpenSearch cluster sertifikaları (TLS, PKCS#8)
# ==================================================================
if [ "$OS_NODE_COUNT" -gt 0 ]; then
    step "3/6  OpenSearch sertifikaları üretiliyor"

    # CA
    openssl genrsa -out "$CERTDIR/opensearch-ca.key" 4096 2>/dev/null
    openssl req -x509 -new -nodes -key "$CERTDIR/opensearch-ca.key" -sha256 -days 3650 \
        -out "$CERTDIR/opensearch-ca.crt" \
        -subj "/CN=LinuxDLP-OpenSearch-CA/O=LinuxDLP/C=TR" 2>/dev/null
    ok "OpenSearch CA üretildi"

    gen_cert() { # gen_cert <CN> <ip|"">
        local cn="$1" ip="$2"
        # Anahtar — PKCS#8'e dönüştür (OpenSearch güvenlik eklentisi PKCS#1 kabul etmez)
        openssl genrsa -out "$CERTDIR/$cn.key.tmp" 2048 2>/dev/null
        openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
            -in "$CERTDIR/$cn.key.tmp" -out "$CERTDIR/$cn.key" 2>/dev/null
        rm -f "$CERTDIR/$cn.key.tmp"

        local san="DNS.1 = $cn"$'\n'"DNS.2 = localhost"
        if [ -n "$ip" ]; then
            san="$san"$'\n'"IP.1 = $ip"$'\n'"IP.2 = 127.0.0.1"
        fi
        cat > "$CERTDIR/$cn.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = $cn
O = LinuxDLP
C = TR
[v3_req]
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = @alt
[alt]
$san
EOF
        openssl req -new -key "$CERTDIR/$cn.key" -out "$CERTDIR/$cn.csr" \
            -config "$CERTDIR/$cn.cnf" 2>/dev/null
        openssl x509 -req -in "$CERTDIR/$cn.csr" \
            -CA "$CERTDIR/opensearch-ca.crt" -CAkey "$CERTDIR/opensearch-ca.key" \
            -CAcreateserial -days 1825 -sha256 \
            -extfile "$CERTDIR/$cn.cnf" -extensions v3_req \
            -out "$CERTDIR/$cn.crt" 2>/dev/null
        rm -f "$CERTDIR/$cn.csr" "$CERTDIR/$cn.cnf"
    }

    # Admin sertifikası (CN=admin) — SAN gerekmez
    gen_cert "admin" ""
    ok "Admin sertifikası üretildi"

    # Her OpenSearch düğümü için node sertifikası
    NODES_DN_YAML=""
    for idx in "${OS_IDX[@]}"; do
        gen_cert "${NODE_NAME[$idx]}" "${NODE_IP[$idx]}"
        NODES_DN_YAML="${NODES_DN_YAML}  - \"CN=${NODE_NAME[$idx]},O=LinuxDLP,C=TR\"\n"
        ok "Node sertifikası: ${NODE_NAME[$idx]}"
    done

    # discovery seed_hosts ve initial_cluster_manager_nodes
    SEED_HOSTS=""
    INITIAL_MGRS=""
    for idx in "${OS_IDX[@]}"; do
        SEED_HOSTS="${SEED_HOSTS}\"${NODE_IP[$idx]}:9300\", "
        INITIAL_MGRS="${INITIAL_MGRS}\"${NODE_NAME[$idx]}\", "
    done
    SEED_HOSTS="${SEED_HOSTS%, }"
    INITIAL_MGRS="${INITIAL_MGRS%, }"
fi

# ==================================================================
# 4) OpenSearch düğümlerini kur
# ==================================================================
if [ "$OS_NODE_COUNT" -gt 0 ]; then
    step "4/6  OpenSearch düğümleri kuruluyor"

    for idx in "${OS_IDX[@]}"; do
        nname="${NODE_NAME[$idx]}"
        nip="${NODE_IP[$idx]}"
        info "→ $nname ($nip) hazırlanıyor..."

        # opensearch.yml üret
        cat > "$WORKDIR/$nname-opensearch.yml" <<EOF
cluster.name: $CLUSTER_NAME
node.name: $nname
node.roles: [ cluster_manager, data, ingest ]
network.host: $nip
http.port: 9200
transport.port: 9300
discovery.seed_hosts: [ $SEED_HOSTS ]
cluster.initial_cluster_manager_nodes: [ $INITIAL_MGRS ]
bootstrap.memory_lock: false

plugins.security.ssl.transport.pemcert_filepath: $nname.crt
plugins.security.ssl.transport.pemkey_filepath: $nname.key
plugins.security.ssl.transport.pemtrustedcas_filepath: opensearch-ca.crt
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: $nname.crt
plugins.security.ssl.http.pemkey_filepath: $nname.key
plugins.security.ssl.http.pemtrustedcas_filepath: opensearch-ca.crt
plugins.security.allow_default_init_securityindex: true
plugins.security.authcz.admin_dn:
  - "CN=admin,O=LinuxDLP,C=TR"
plugins.security.nodes_dn:
$(echo -e "$NODES_DN_YAML")
plugins.security.audit.type: internal_opensearch
plugins.security.restapi.roles_enabled: [ "all_access", "security_rest_api_access" ]
EOF

        # Uzakta 0700, bağlanan kullanıcıya ait geçici dizin (paylaşımlı/777 dizin YOK)
        RT=$(node_run_user "$idx" "mktemp -d /tmp/dlp-os.XXXXXX") || error "$nname: uzak geçici dizin oluşturulamadı"
        [[ "$RT" == /tmp/dlp-os.* ]] || error "$nname: beklenmeyen uzak dizin: $RT"

        # Uzak provizyon scripti
        cat > "$WORKDIR/$nname-provision.sh" <<PROV
#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive

# Çekirdek gereksinimi (OpenSearch)
sysctl -w vm.max_map_count=262144 >/dev/null 2>&1 || true
grep -q vm.max_map_count /etc/sysctl.conf || echo 'vm.max_map_count=262144' >> /etc/sysctl.conf

if ! dpkg -l opensearch >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq curl gnupg apt-transport-https openssl
    curl -fsSL https://artifacts.opensearch.org/publickeys/opensearch.pgp \
        | gpg --batch --yes --dearmor -o /usr/share/keyrings/opensearch-keyring.gpg
    chmod 644 /usr/share/keyrings/opensearch-keyring.gpg
    echo "deb [signed-by=/usr/share/keyrings/opensearch-keyring.gpg] https://artifacts.opensearch.org/releases/bundle/opensearch/2.x/apt stable main" \
        > /etc/apt/sources.list.d/opensearch.list
    apt-get update -qq
    OPENSEARCH_INITIAL_ADMIN_PASSWORD='$OS_ADMIN_PASS' apt-get install -y -qq opensearch=$OPENSEARCH_VERSION || \
    OPENSEARCH_INITIAL_ADMIN_PASSWORD='$OS_ADMIN_PASS' apt-get install -y -qq opensearch
fi

# Demo sertifikalarını temizle, bizimkileri yerleştir
install -d -o opensearch -g opensearch -m 0750 /etc/opensearch
for f in $nname.crt opensearch-ca.crt; do
    install -o opensearch -g opensearch -m 0640 $RT/\$f /etc/opensearch/\$f
done
# Özel anahtar baştan 0600 (sahibi opensearch servisi) olarak yerleştirilir
install -o opensearch -g opensearch -m 0600 $RT/$nname.key /etc/opensearch/$nname.key

# opensearch.yml'i bizimkiyle değiştir (demo güvenlik satırlarını kaldır)
install -o opensearch -g opensearch -m 0640 $RT/opensearch.yml /etc/opensearch/opensearch.yml

# Admin parolasını security index init için servise ortam değişkeni olarak ver
install -d /etc/systemd/system/opensearch.service.d
cat > /etc/systemd/system/opensearch.service.d/admin.conf <<EOC
[Service]
Environment=OPENSEARCH_INITIAL_ADMIN_PASSWORD=$OS_ADMIN_PASS
EOC

systemctl daemon-reload
systemctl enable opensearch >/dev/null 2>&1 || true
systemctl restart opensearch
echo "OpenSearch $nname yeniden başlatıldı"
PROV

        # Dosyaları gönder ve çalıştır
        node_push "$idx" "$CERTDIR/$nname.crt"        "$RT/" || error "$nname: cert kopyalanamadı"
        node_push "$idx" "$CERTDIR/$nname.key"        "$RT/" || error "$nname: key kopyalanamadı"
        node_push "$idx" "$CERTDIR/opensearch-ca.crt" "$RT/" || error "$nname: CA kopyalanamadı"
        node_push "$idx" "$WORKDIR/$nname-opensearch.yml" "$RT/opensearch.yml"
        node_push "$idx" "$WORKDIR/$nname-provision.sh"   "$RT/provision.sh"
        prov_rc=0
        node_run  "$idx" "bash $RT/provision.sh" || prov_rc=$?
        node_run  "$idx" "rm -rf $RT" || warn "$nname: geçici dizin silinemedi: $RT"
        [ "$prov_rc" = 0 ] || error "$nname: OpenSearch provizyonu başarısız"
        ok "$nname OpenSearch kuruldu"
    done

    info "OpenSearch cluster'ının ayağa kalkması için ~30sn bekleniyor..."
    sleep 30

    # Sağlık kontrolü (ilk OS düğümü üzerinden)
    first="${OS_IDX[0]}"
    if node_run "$first" "curl -s --cacert /etc/opensearch/opensearch-ca.crt -u admin:'$OS_ADMIN_PASS' https://localhost:9200/_cluster/health" 2>/dev/null | grep -q '"status"'; then
        ok "OpenSearch cluster yanıt veriyor"
    else
        warn "OpenSearch cluster henüz hazır değil olabilir; birkaç dakika içinde toparlanır."
        warn "Kontrol: ssh $(node_target "$first") 'sudo journalctl -u opensearch -n 50'"
    fi
fi

# ==================================================================
# 5) App düğümü (dlp-server + PostgreSQL + Redis + web)
# ==================================================================
step "5/6  App düğümü kuruluyor (${NODE_IP[$APP_IDX]})"

# Artefaktları hazırla: binary + web/dist + agent deb + install-server.sh
APP_BUNDLE="$WORKDIR/app-bundle"
mkdir -p "$APP_BUNDLE"
[ -f "$REPO_ROOT/server/dlp-server" ] && cp "$REPO_ROOT/server/dlp-server" "$APP_BUNDLE/dlp-server"
[ -f "$REPO_ROOT/dlp-server" ]        && cp "$REPO_ROOT/dlp-server" "$APP_BUNDLE/dlp-server"
[ -d "$REPO_ROOT/server/web/dist" ]   && { mkdir -p "$APP_BUNDLE/web"; cp -r "$REPO_ROOT/server/web/dist" "$APP_BUNDLE/web/dist"; }
[ -d "$REPO_ROOT/web/dist" ]          && { mkdir -p "$APP_BUNDLE/web"; cp -r "$REPO_ROOT/web/dist" "$APP_BUNDLE/web/dist"; }
cp "$SCRIPT_DIR/install-server.sh" "$APP_BUNDLE/install-server.sh"
mkdir -p "$APP_BUNDLE/deb"
AGENT_DEB=$(ls "$REPO_ROOT"/deb/dlp-agent_*.deb "$REPO_ROOT"/dlp-agent_*.deb 2>/dev/null | head -1)
[ -n "$AGENT_DEB" ] && cp "$AGENT_DEB" "$APP_BUNDLE/deb/"

if [ ! -f "$APP_BUNDLE/dlp-server" ]; then
    warn "dlp-server binary bulunamadı — app düğümünde Makefile ile derlemeniz gerekebilir."
    warn "Derlemek için: (repo kökünde) make build-server"
fi

# OpenSearch bağlantı override'ları
OS_OVERRIDE_ENV=""
if [ "$OS_NODE_COUNT" -gt 0 ]; then
    os_first_ip="${NODE_IP[${OS_IDX[0]}]}"
    OS_URL="https://${os_first_ip}:9200"
    OS_OVERRIDE_ENV="SKIP_OPENSEARCH=1 \
OPENSEARCH_URL_OVERRIDE=$OS_URL \
OPENSEARCH_USERNAME_OVERRIDE=admin \
OPENSEARCH_PASSWORD_OVERRIDE=$OS_ADMIN_PASS \
OPENSEARCH_CA_CERT_OVERRIDE=/etc/dlp-server/certs/opensearch-ca.crt"
fi

# Bundle'ı gönder
# Uzakta 0700, bağlanan kullanıcıya ait geçici dizin; root'un çalıştırdığı install-server.sh
# başka kullanıcıların yazabileceği bir yerden çalışmaz.
APP_RT=$(node_run_user "$APP_IDX" "mktemp -d /tmp/dlp-app.XXXXXX") || error "app: uzak geçici dizin oluşturulamadı"
[[ "$APP_RT" == /tmp/dlp-app.* ]] || error "app: beklenmeyen uzak dizin: $APP_RT"
node_push "$APP_IDX" "$APP_BUNDLE/." "$APP_RT/"
node_run  "$APP_IDX" "chmod +x $APP_RT/install-server.sh"

# install-server.sh'i override'larla çalıştır (--fresh GEÇİRİLMEZ: mevcut veri korunur)
app_rc=0
node_run "$APP_IDX" "cd $APP_RT && $OS_OVERRIDE_ENV bash install-server.sh" || app_rc=$?
if [ "$app_rc" != 0 ]; then
    node_run "$APP_IDX" "rm -rf $APP_RT" || true
    error "App düğümü kurulumu başarısız (install-server.sh)"
fi

# OpenSearch CA'sını app düğümüne yerleştir ve dlp-server'ı yeniden başlat
if [ "$OS_NODE_COUNT" -gt 0 ]; then
    node_run  "$APP_IDX" "mkdir -p /etc/dlp-server/certs"
    node_push "$APP_IDX" "$CERTDIR/opensearch-ca.crt" "$APP_RT/opensearch-ca.crt"
    node_run  "$APP_IDX" "install -m 0644 -o root $APP_RT/opensearch-ca.crt /etc/dlp-server/certs/opensearch-ca.crt && systemctl restart dlp-server || true"
    ok "App düğümü OpenSearch cluster'a bağlandı (CA yerleştirildi)"
fi
node_run "$APP_IDX" "rm -rf $APP_RT" || true
ok "App düğümü kuruldu: dlp-server, PostgreSQL, Redis, web panel"

# ==================================================================
# 6) Özet
# ==================================================================
step "6/6  Kurulum tamamlandı"
APP_IP="${NODE_IP[$APP_IDX]}"
echo ""
ok "LinuxDLP cluster kurulumu tamamlandı 🎉"
echo ""
echo "  Yönetim paneli : https://$APP_IP:9443"
echo "  Ajan portu     : $APP_IP:8443 (mTLS)"
if [ "$OS_NODE_COUNT" -gt 0 ]; then
echo "  OpenSearch     : $OS_NODE_COUNT düğümlü cluster ($CLUSTER_NAME)"
echo "  OS admin parola: $OS_ADMIN_PASS"
echo "                   (saklayın — _cluster/health vb. için)"
fi
echo ""
echo "  Sonraki adım: Web panelinden enrollment token üretip uç noktalara"
echo "  dlp-agent DEB paketini dağıtın."
echo ""
warn "OS admin parolasını güvenli bir yere kaydedin; bu ekran kapanınca kaybolur."
