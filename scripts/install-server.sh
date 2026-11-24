#!/bin/bash

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log()   { echo -e "${GREEN}[+]${NC} $*"; }
info()  { echo -e "${BLUE}[i]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; exit 1; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }

[ "$(id -u)" != "0" ] && error "Root yetkisi gerekli: sudo bash install-server.sh"

# Bayraklar:
#   --fresh        Mevcut veritabanını (linuxdlp) ve kullanıcıyı (dlp) SİLER; sertifikaları
#                  ve config.env'i yeniden üretir. Varsayılan DEĞİLDİR.
#   --yes-i-know   --fresh için etkileşimsiz onay (terminal yoksa zorunlu).
#   --firewall     ufw kuruluysa yalnızca ajan (8443) ve panel (9443) portlarını açar.
#                  Varsayılan KAPALI; ufw'yi etkinleştirmez, yalnızca kural ekler.
# Bayraksız çalıştırma mevcut veri/CA/config.env'i korur (güncelleme/yeniden kurulum).
FRESH=0; YES_I_KNOW=0; FIREWALL=0
for _arg in "$@"; do
    case "$_arg" in
        --fresh)      FRESH=1 ;;
        --yes-i-know) YES_I_KNOW=1 ;;
        --firewall)   FIREWALL=1 ;;
        -h|--help)    sed -n '/^# Bayraklar:/,/^# Bayraksız/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)            error "Bilinmeyen bayrak: $_arg (--fresh, --yes-i-know, --firewall)" ;;
    esac
done

if [ "$FRESH" = 1 ]; then
    warn "--fresh: 'linuxdlp' veritabanı ve 'dlp' kullanıcısı SİLİNECEK; tüm olay/politika verisi kaybolur."
    if [ "$YES_I_KNOW" != 1 ]; then
        [ -t 0 ] || error "--fresh etkileşimsiz ortamda --yes-i-know gerektirir"
        read -r -p "Onaylamak için 'linuxdlp' yazın: " _confirm
        [ "$_confirm" = "linuxdlp" ] || error "Onay verilmedi, iptal edildi"
    fi
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY="${SCRIPT_DIR}/dlp-server"
CONF_DIR="/etc/dlp-server"
CERT_DIR="$CONF_DIR/certs"
ENV_FILE="$CONF_DIR/config.env"
DATA_DIR="/var/lib/dlp-server"
LOG_DIR="/var/log/dlp-server"
SERVICE_FILE="/lib/systemd/system/dlp-server.service"

OPENSEARCH_VERSION="2.13.0"
OPENSEARCH_PORT=9200

echo ""
echo -e "${BLUE}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║        LinuxDLP Server Kurulumu Başlıyor         ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════╝${NC}"
echo ""

log "Sistem bağımlılıkları kuruluyor..."
apt-get update -qq
apt-get install -y -qq \
    postgresql postgresql-client \
    redis-server \
    openssl \
    curl wget \
    ca-certificates \
    gnupg \
    openjdk-17-jre-headless 2>/dev/null || true
ok "Sistem bağımlılıkları kuruldu"

log "Güvenli random şifreler üretiliyor..."
rand_pass() { openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 24; }

# Mevcut config.env varsa (ve --fresh değilse) DB/Redis parolaları ve dosyanın kendisi korunur:
# yeni parola üretmek mevcut PostgreSQL/Redis ile uyumsuzluk yaratırdı.
KEEP_ENV=0
[ "$FRESH" = 0 ] && [ -f "$ENV_FILE" ] && KEEP_ENV=1
env_get() { grep -m1 "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true; }

DB_PASSWORD=""; REDIS_PASSWORD=""
if [ "$KEEP_ENV" = 1 ]; then
    DB_PASSWORD=$(env_get DB_PASSWORD)
    REDIS_PASSWORD=$(env_get REDIS_PASSWORD)
    info "Mevcut config.env bulundu: DB/Redis parolaları ve ayarlar korunuyor"
fi
[ -n "$DB_PASSWORD" ] || DB_PASSWORD=$(rand_pass)
[ -n "$REDIS_PASSWORD" ] || REDIS_PASSWORD=$(rand_pass)
OPENSEARCH_ADMIN_PASS=$(rand_pass)

ok "Şifreler üretildi"

log "Sistem kullanıcısı ve dizinler oluşturuluyor..."
if ! id -u dlp-server >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin \
        --comment "LinuxDLP Server" dlp-server
fi
mkdir -p "$CONF_DIR" "$CERT_DIR" "$DATA_DIR" "$LOG_DIR"
ok "Dizinler hazır"

log "PostgreSQL yapılandırılıyor..."
systemctl start postgresql
systemctl enable postgresql

pg() { sudo -u postgres psql -v ON_ERROR_STOP=1 -tA "$@"; }
if [ "$FRESH" = 1 ]; then
    warn "--fresh: veritabanı ve kullanıcı siliniyor"
    pg -c "DROP DATABASE IF EXISTS linuxdlp;"
    pg -c "DROP USER IF EXISTS dlp;"
fi
# Parola komut satırına (ps) değil stdin'e verilir. Rol varsa yalnızca parola eşitlenir.
if [ "$(pg -c "SELECT 1 FROM pg_roles WHERE rolname='dlp'")" = "1" ]; then
    echo "ALTER USER dlp WITH PASSWORD '$DB_PASSWORD';" | pg >/dev/null
    info "Mevcut 'dlp' kullanıcısı korundu (parola config.env ile eşitlendi)"
else
    echo "CREATE USER dlp WITH PASSWORD '$DB_PASSWORD';" | pg >/dev/null
fi
if [ "$(pg -c "SELECT 1 FROM pg_database WHERE datname='linuxdlp'")" = "1" ]; then
    info "Mevcut 'linuxdlp' veritabanı korundu"
else
    pg -c "CREATE DATABASE linuxdlp OWNER dlp;"
fi
pg -c "GRANT ALL PRIVILEGES ON DATABASE linuxdlp TO dlp;"
ok "PostgreSQL hazır (kullanıcı: dlp)"

log "Redis yapılandırılıyor..."
REDIS_CONF="/etc/redis/redis.conf"
# redis_set <anahtar> <değer>: varsa (yorum satırı olmayan) satırı değiştirir, yoksa ekler.
redis_set() {
    if grep -qE "^[[:space:]]*$1[[:space:]]" "$REDIS_CONF"; then
        sed -i -E "s|^[[:space:]]*$1[[:space:]].*|$1 $2|" "$REDIS_CONF"
    else
        echo "$1 $2" >> "$REDIS_CONF"
    fi
}
if [ -f "$REDIS_CONF" ]; then
    redis_set requirepass "$REDIS_PASSWORD"
    redis_set bind "127.0.0.1 ::1"
    # Kalıcılık (AOF) + bellek dolunca anahtar silme yok: kuyruk/oturum verisi sessizce kaybolmasın.
    redis_set appendonly yes
    redis_set appendfsync everysec
    redis_set maxmemory-policy noeviction
fi
systemctl restart redis-server
systemctl enable redis-server
ok "Redis hazır"

# SKIP_OPENSEARCH=1: çok-node kurulumda OpenSearch ayrı worker düğümlerinde
# cluster-install.sh ile kurulur; bu app düğümünde yerel OpenSearch kurulmaz.
if [ "${SKIP_OPENSEARCH:-0}" = "1" ]; then
    info "Yerel OpenSearch atlanıyor (cluster modu) — harici cluster'a bağlanılacak"
else
log "OpenSearch kuruluyor (${OPENSEARCH_VERSION})..."

if ! command -v opensearch >/dev/null 2>&1 && [ ! -d "/usr/share/opensearch" ]; then
    # Depo imzası apt tarafından doğrulanır (trusted=yes YOK); anahtar alınamazsa depo eklenmez.
    if curl -fsSL https://artifacts.opensearch.org/publickeys/opensearch.pgp \
        | gpg --batch --yes --dearmor -o /usr/share/keyrings/opensearch-keyring.gpg; then
        chmod 644 /usr/share/keyrings/opensearch-keyring.gpg
        echo "deb [signed-by=/usr/share/keyrings/opensearch-keyring.gpg] https://artifacts.opensearch.org/releases/bundle/opensearch/2.x/apt stable main" \
            > /etc/apt/sources.list.d/opensearch.list

        export OPENSEARCH_INITIAL_ADMIN_PASSWORD="$OPENSEARCH_ADMIN_PASS"
        apt-get update -qq 2>/dev/null || true
        apt-get install -y -qq opensearch 2>/dev/null || warn "OpenSearch apt kurulumu başarısız, manuel devam"
    else
        warn "OpenSearch GPG anahtarı indirilemedi; depo eklenmedi, OpenSearch'i manuel kurun"
    fi
fi

OPENSEARCH_CONF="/etc/opensearch/opensearch.yml"
if [ -f "$OPENSEARCH_CONF" ]; then
    cat >> "$OPENSEARCH_CONF" << 'EOF'

# LinuxDLP — dahili kullanım
network.host: 127.0.0.1
plugins.security.disabled: true
EOF
fi

systemctl start opensearch 2>/dev/null || warn "OpenSearch başlatılamadı, sonradan manuel başlatın"
systemctl enable opensearch 2>/dev/null || true
ok "OpenSearch hazır (port: ${OPENSEARCH_PORT})"
fi

log "CA ve TLS sertifikaları oluşturuluyor..."

HOSTNAME=$(hostname -f 2>/dev/null || hostname)
SERVER_IP=$(hostname -I | awk '{print $1}')

# Mevcut CA/JWT anahtarları korunur (yeniden üretmek kayıtlı tüm ajanları ve oturumları bozar).
# Sunucu sertifikası yoksa veya 30 gün içinde dolacaksa yenilenir (CA aynı kaldığından zararsız).
need_file() { [ "$FRESH" = 1 ] || [ ! -f "$1" ]; }
SRV_CRT_OK=0
if ! need_file "$CERT_DIR/server.crt" && ! need_file "$CERT_DIR/server.key" \
   && openssl x509 -checkend 2592000 -noout -in "$CERT_DIR/server.crt" >/dev/null 2>&1; then
    SRV_CRT_OK=1
fi

# PKI: kök CA (10 yıl, yalnızca ara CA imzalamak için) + kökten imzalı ara CA
# (2 yıl, pathlen:0). Servis YALNIZCA ara CA anahtarını kullanır; kök anahtar
# root:root 0600 kalır ve operatör tarafından çevrimdışı saklanmalıdır.
ROOT_CRT="$CERT_DIR/ca.crt"; ROOT_KEY="$CERT_DIR/ca.key"
INT_CRT="$CERT_DIR/interm.crt"; INT_KEY="$CERT_DIR/interm.key"
NEED_INT=0

if [ "$FRESH" = 1 ] || [ ! -f "$ROOT_CRT" ]; then
    openssl genrsa -out "$ROOT_KEY" 4096 2>/dev/null
    openssl req -new -x509 -days 3650 -sha256 -key "$ROOT_KEY" -out "$ROOT_CRT" \
        -subj "/CN=LinuxDLP-CA/O=LinuxDLP/C=TR" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    ok "Kök CA sertifikası oluşturuldu"
    SRV_CRT_OK=0
    NEED_INT=1
    rm -f "$INT_CRT" "$INT_KEY"
elif [ ! -f "$ROOT_KEY" ] && { [ ! -f "$INT_CRT" ] || [ ! -f "$INT_KEY" ]; }; then
    # Kök yeniden üretilirse tüm kayıtlı ajanlar bozulur; bu yüzden durulur.
    error "Kök CA anahtarı ($ROOT_KEY) yok ve ara CA da kurulu değil. Çevrimdışı yedekten ca.key dosyasını geri koyup betiği tekrar çalıştırın."
else
    info "Mevcut kök CA korunuyor"
fi

if [ ! -f "$INT_CRT" ] || [ ! -f "$INT_KEY" ]; then
    NEED_INT=1   # eski kurulum (yalnızca kök CA) → ara CA mevcut kökten üretilir
elif ! openssl x509 -checkend 2592000 -noout -in "$INT_CRT" >/dev/null 2>&1; then
    NEED_INT=1   # ara CA 30 gün içinde doluyor → aynı anahtarla yenilenir
fi

if [ "$NEED_INT" = 1 ]; then
    [ -f "$ROOT_KEY" ] || error "Ara CA üretilemiyor/yenilenemiyor: kök anahtar ($ROOT_KEY) gerekli. Çevrimdışı yedekten geçici olarak geri koyun."
    [ -f "$INT_KEY" ] || openssl genrsa -out "$INT_KEY" 4096 2>/dev/null
    INT_TMP=$(mktemp -d)
    cat > "$INT_TMP/int.cnf" << 'EOF'
[v3_int]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
    openssl req -new -key "$INT_KEY" -out "$INT_TMP/int.csr" \
        -subj "/CN=LinuxDLP-Intermediate-CA/O=LinuxDLP/C=TR" 2>/dev/null
    openssl x509 -req -sha256 -days 730 -in "$INT_TMP/int.csr" \
        -CA "$ROOT_CRT" -CAkey "$ROOT_KEY" -CAcreateserial \
        -extfile "$INT_TMP/int.cnf" -extensions v3_int \
        -out "$INT_CRT" 2>/dev/null
    rm -rf "$INT_TMP"
    ok "Ara CA sertifikası oluşturuldu/yenilendi (2 yıl, pathlen:0)"
else
    info "Mevcut ara CA korunuyor"
fi

if [ "$SRV_CRT_OK" = 1 ]; then
    info "Mevcut sunucu sertifikası geçerli, korunuyor"
else
openssl genrsa -out "$CERT_DIR/server.key" 2048 2>/dev/null

cat > /tmp/dlp-san.cnf << EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no
[req_distinguished_name]
CN = $HOSTNAME
O = LinuxDLP
C = TR
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = $HOSTNAME
DNS.2 = localhost
IP.1 = $SERVER_IP
IP.2 = 127.0.0.1
EOF

openssl req -new -key "$CERT_DIR/server.key" -out /tmp/dlp-server.csr \
    -config /tmp/dlp-san.cnf 2>/dev/null
openssl x509 -req -days 365 \
    -in /tmp/dlp-server.csr \
    -CA "$INT_CRT" \
    -CAkey "$INT_KEY" \
    -CAcreateserial \
    -extfile /tmp/dlp-san.cnf \
    -extensions v3_req \
    -out "$CERT_DIR/server.crt" 2>/dev/null
# Zincir dosyası: yaprak + ara CA (ajanlar yalnızca kök CA'ya güvenir).
cat "$INT_CRT" >> "$CERT_DIR/server.crt"
rm -f /tmp/dlp-san.cnf /tmp/dlp-server.csr
ok "Server TLS sertifikası oluşturuldu (SAN: $HOSTNAME, $SERVER_IP)"
fi

if need_file "$CERT_DIR/jwt_private.pem" || need_file "$CERT_DIR/jwt_public.pem"; then
    openssl genrsa 2048 2>/dev/null \
        | openssl rsa -traditional -out "$CERT_DIR/jwt_private.pem" 2>/dev/null \
        || openssl genrsa -out "$CERT_DIR/jwt_private.pem" 2048 2>/dev/null
    openssl rsa -in "$CERT_DIR/jwt_private.pem" \
        -pubout -out "$CERT_DIR/jwt_public.pem" 2>/dev/null
    ok "JWT RSA anahtarları oluşturuldu"
else
    info "Mevcut JWT anahtarları korunuyor"
fi

# Sır şifreleme master anahtarı (AES-256-GCM) — DB'deki SMTP/LDAP/Kerberos
# parolalarını at-rest şifreler. DATA_DIR'de tutulur (servis buraya yazabilir).
# ÖNEMLİ: Bu anahtar kaybolursa şifreli sırlar geri alınamaz — yedekleyin.
SECRET_KEY_FILE="$DATA_DIR/secret.key"
if [ ! -f "$SECRET_KEY_FILE" ]; then
    openssl rand -base64 32 | tr -d '\n' > "$SECRET_KEY_FILE"
    ok "Sır şifreleme anahtarı üretildi: $SECRET_KEY_FILE (yedekleyin!)"
else
    info "Mevcut sır şifreleme anahtarı korunuyor: $SECRET_KEY_FILE"
fi
chmod 600 "$SECRET_KEY_FILE"

log "Yapılandırma dosyası oluşturuluyor..."

if [ "$KEEP_ENV" = 1 ]; then
    info "Mevcut config.env değiştirilmedi: $ENV_FILE"
    [ -z "${OPENSEARCH_URL_OVERRIDE:-}" ] || warn "config.env korunduğu için OpenSearch override'ları uygulanmadı (--fresh veya elle düzenleyin)"
else
cat > "$ENV_FILE" << EOF
# LinuxDLP Server — Otomatik oluşturuldu: $(date -u +%Y-%m-%dT%H:%M:%SZ)
# /etc/dlp-server/config.env

DB_HOST=localhost
DB_PORT=5432
DB_USER=dlp
DB_PASSWORD=$DB_PASSWORD
DB_NAME=linuxdlp
DB_SSLMODE=disable

REDIS_ADDR=localhost:6379
REDIS_PASSWORD=$REDIS_PASSWORD

AGENT_PORT=8443
ADMIN_PORT=9443
HOST=0.0.0.0
# Ayrı dinleme adresi (isteğe bağlı; boşsa HOST): ADMIN_LISTEN=10.0.0.5  AGENT_LISTEN=0.0.0.0

TLS_CA_CERT=$CERT_DIR/ca.crt
TLS_INTERMEDIATE_CERT=$CERT_DIR/interm.crt
TLS_CA_KEY=$CERT_DIR/interm.key
TLS_SERVER_CERT=$CERT_DIR/server.crt
TLS_SERVER_KEY=$CERT_DIR/server.key
JWT_PRIVATE_KEY=$CERT_DIR/jwt_private.pem
JWT_PUBLIC_KEY=$CERT_DIR/jwt_public.pem

# Sır şifreleme master anahtarı (AES-256-GCM). Kaybolursa şifreli sırlar
# (SMTP/LDAP/Kerberos parolaları) geri alınamaz — bu dosyayı yedekleyin.
SECRET_KEY_FILE=$SECRET_KEY_FILE

# Sertifika iptal listesi (CRL). İptal edilen ajan sertifikaları burada
# CA-imzalı olarak üretilir; mTLS handshake'te iptal kontrolü yapılır.
CRL_PATH=$DATA_DIR/crl.pem

# OpenSearch (tek-node: localhost; cluster: app→worker düğümleri override edilir)
OPENSEARCH_URL=${OPENSEARCH_URL_OVERRIDE:-http://localhost:${OPENSEARCH_PORT}}
OPENSEARCH_USERNAME=${OPENSEARCH_USERNAME_OVERRIDE:-}
OPENSEARCH_PASSWORD=${OPENSEARCH_PASSWORD_OVERRIDE:-}
OPENSEARCH_INDEX=linuxdlp-events
OPENSEARCH_CA_CERT=${OPENSEARCH_CA_CERT_OVERRIDE:-}
OPENSEARCH_INSECURE=${OPENSEARCH_INSECURE_OVERRIDE:-false}

EMAIL_ENABLED=false
SMTP_HOST=
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
EMAIL_FROM=
EMAIL_RECIPIENTS=

SYSLOG_ENABLED=false
SYSLOG_NETWORK=udp
SYSLOG_ADDRESS=localhost:514
EOF

fi
# Eski kurulumlar (config.env korunmuş olsa da): servis kök değil ara CA anahtarını kullansın.
set_env() { if grep -q "^$1=" "$ENV_FILE"; then sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; else echo "$1=$2" >> "$ENV_FILE"; fi; }
set_env TLS_INTERMEDIATE_CERT "$CERT_DIR/interm.crt"
set_env TLS_CA_KEY "$CERT_DIR/interm.key"
ok "config.env hazır: $ENV_FILE"

if [ -f "$BINARY" ]; then
    install -m 755 "$BINARY" /usr/bin/dlp-server
    ok "Binary kuruldu: /usr/bin/dlp-server"
else
    warn "dlp-server binary bulunamadı ($BINARY). Makefile ile derleyin: make build-server"
fi

if [ -d "$SCRIPT_DIR/web/dist" ]; then
    mkdir -p /usr/share/dlp-server/web
    cp -r "$SCRIPT_DIR/web/dist" /usr/share/dlp-server/web/
    ok "Web dashboard kuruldu"
fi

mkdir -p /opt/dlp-server/agent
AGENT_DEB=$(ls "$SCRIPT_DIR"/deb/dlp-agent_*.deb "$SCRIPT_DIR"/dlp-agent_*.deb 2>/dev/null | head -1)
if [ -n "$AGENT_DEB" ]; then
    cp "$AGENT_DEB" /opt/dlp-server/agent/dlp-agent.deb
    chmod 644 /opt/dlp-server/agent/dlp-agent.deb
    ok "Agent DEB paketi kopyalandı: /opt/dlp-server/agent/dlp-agent.deb"
else
    warn "Agent DEB bulunamadı (dlp-agent_*.deb). Web panelinden paket indirme çalışmaz."
    warn "Çözüm: make deb-agent && scp dlp-agent_*.deb sunucu:/opt/dlp-server/agent/dlp-agent.deb"
fi

log "systemd servis kaydı yapılıyor..."

cat > "$SERVICE_FILE" << 'EOF'
[Unit]
Description=LinuxDLP Server - Data Loss Prevention Management
Documentation=https://github.com/linuxdlp/server
After=network-online.target postgresql.service redis.service redis-server.service
Wants=network-online.target

[Service]
Type=simple
User=dlp-server
Group=dlp-server
EnvironmentFile=/etc/dlp-server/config.env
Environment=AGENT_DEB_PATH=/opt/dlp-server/agent/dlp-agent.deb
Environment=WEB_DIR=/usr/share/dlp-server/web/dist
ExecStart=/usr/bin/dlp-server
WorkingDirectory=/usr/share/dlp-server
Restart=on-failure
RestartSec=10s
TimeoutStopSec=30s

# Sertleştirme (ISO 27001 A.8.9). Sunucunun yazdığı yerler: secret.key,
# initial-admin-password, crl.pem, license.lic (/var/lib/dlp-server) ve log.
# /etc/dlp-server (sertifikalar, config.env) ve /opt/dlp-server/agent (ajan
# .deb) yalnızca okunur.
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/dlp-server /var/log/dlp-server
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallArchitectures=native
# Filtrelenen çağrı süreci öldürmesin, EPERM dönsün (Go açılışta setrlimit dener).
SystemCallErrorNumber=EPERM
# 1024 altı bir port (örn. 443) için drop-in ile CAP_NET_BIND_SERVICE verin:
# docs/OPERASYON.md
CapabilityBoundingSet=
UMask=0077

StandardOutput=journal
StandardError=journal
SyslogIdentifier=dlp-server

[Install]
WantedBy=multi-user.target
EOF

chown -R root:dlp-server "$CONF_DIR"
chmod 750 "$CONF_DIR" "$CERT_DIR"
chmod 640 "$ENV_FILE"
chmod 640 "$CERT_DIR"/*.key "$CERT_DIR"/*.pem 2>/dev/null || true
chmod 644 "$CERT_DIR"/*.crt 2>/dev/null || true
# Kök CA anahtarı servise AÇIK DEĞİL: yalnızca root okuyabilir.
if [ -f "$CERT_DIR/ca.key" ]; then
    chown root:root "$CERT_DIR/ca.key"
    chmod 600 "$CERT_DIR/ca.key"
    warn "KÖK CA ANAHTARI $CERT_DIR/ca.key: çevrimdışı (şifreli USB/kasa) yedekleyin ve SUNUCUDAN KALDIRIN."
    warn "Servis ca.key'e ihtiyaç duymaz; yalnızca ara CA yenilemek (2 yılda bir) için geçici olarak geri koyulur."
fi
chown -R dlp-server:dlp-server "$DATA_DIR" "$LOG_DIR"
chmod 750 "$DATA_DIR" "$LOG_DIR"

systemctl daemon-reload
systemctl enable dlp-server.service

if [ "$FIREWALL" = 1 ]; then
    if command -v ufw >/dev/null 2>&1; then
        ufw allow 8443/tcp comment 'LinuxDLP agent (mTLS)' >/dev/null
        ufw allow 9443/tcp comment 'LinuxDLP panel' >/dev/null
        ok "ufw: 8443/tcp (ajan) ve 9443/tcp (panel) izin verildi (ufw durumu: $(ufw status | head -1))"
    else
        warn "--firewall istendi ama ufw kurulu değil; atlandı"
    fi
fi

log "Agent sertifika üretme betiği oluşturuluyor..."

cat > /usr/local/bin/dlp-new-agent-cert << HEREDOC
#!/bin/bash
# Kullanım: sudo dlp-new-agent-cert <hostname>
# Agent için ara CA ile imzalanmış TLS sertifikası (yaprak+ara zinciri) üretir.
set -e
AGENT_HOSTNAME="\${1:-agent-\$(hostname -s)}"
CERT_DIR="$CERT_DIR"
OUT_DIR="/tmp/dlp-agent-\$AGENT_HOSTNAME"
mkdir -p "\$OUT_DIR"
openssl genrsa -out "\$OUT_DIR/agent.key" 2048 2>/dev/null
openssl req -new -key "\$OUT_DIR/agent.key" -out "\$OUT_DIR/agent.csr" \\
    -subj "/CN=\$AGENT_HOSTNAME/O=LinuxDLP/C=TR" 2>/dev/null
openssl x509 -req -days 365 \\
    -in "\$OUT_DIR/agent.csr" \\
    -CA "\$CERT_DIR/interm.crt" \\
    -CAkey "\$CERT_DIR/interm.key" \\
    -CAcreateserial \\
    -out "\$OUT_DIR/agent.crt" 2>/dev/null
# Zincir: yaprak + ara CA (ajan kök CA'ya güvenir)
cat "\$CERT_DIR/interm.crt" >> "\$OUT_DIR/agent.crt"
cp "\$CERT_DIR/ca.crt" "\$OUT_DIR/"
rm "\$OUT_DIR/agent.csr"
chmod 600 "\$OUT_DIR/agent.key"
echo ""
echo "Sertifikalar hazır: \$OUT_DIR/"
echo "  ca.crt     → Agent'a /etc/dlp-agent/certs/ca.crt olarak kopyalayın"
echo "  agent.crt  → Agent'a /etc/dlp-agent/certs/agent.crt olarak kopyalayın"
echo "  agent.key  → Agent'a /etc/dlp-agent/certs/agent.key olarak kopyalayın"
HEREDOC
chmod +x /usr/local/bin/dlp-new-agent-cert
ok "dlp-new-agent-cert yardımcı komutu kuruldu"

if [ -f /usr/bin/dlp-server ]; then
    systemctl start dlp-server.service
    sleep 2
    if systemctl is-active --quiet dlp-server.service; then
        ok "dlp-server servisi çalışıyor"
    else
        warn "Servis başlamadı. Log: journalctl -u dlp-server -n 20"
    fi
fi

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║          LinuxDLP Server Kurulumu Tamamlandı             ║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║${NC}  Admin API   : https://${SERVER_IP}:9443                    ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  Agent API   : https://${SERVER_IP}:8443 (mTLS)             ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  OpenSearch  : http://localhost:${OPENSEARCH_PORT}                 ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  Config      : $ENV_FILE            ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  Sertifikalar: $CERT_DIR                      ${GREEN}║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║${NC}  DB Şifresi  : $(echo $DB_PASSWORD | head -c 8)... (config.env'de tam hali)  ${GREEN}║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║${NC}  İlk admin şifresi: /var/lib/dlp-server/initial-admin-password${GREEN}║${NC}"
echo -e "${GREEN}║${NC}  Komut: sudo cat /var/lib/dlp-server/initial-admin-password${GREEN}║${NC}"
echo -e "${GREEN}╠══════════════════════════════════════════════════════════╣${NC}"
echo -e "${GREEN}║${NC}  Agent dağıtımı:                                          ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}    1) Web panelde server_external_ip ayarlayın             ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}    2) Ayarlar > Agent İndir butonunu kullanın              ${GREEN}║${NC}"
echo -e "${GREEN}║${NC}    3) ZIP içindeki deb + setup.conf'u dağıtın              ${GREEN}║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}  Tüm şifreler: $ENV_FILE${NC}"
echo -e "${YELLOW}  Bu dosyayı güvenli saklayın!${NC}"
echo ""
