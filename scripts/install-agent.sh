#!/bin/bash

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_SRC="${1:-$SCRIPT_DIR/config.ini}"
BINARY_SRC="$SCRIPT_DIR/dlp-agent"
SERVICE_SRC="$SCRIPT_DIR/dlp-agent.service"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

log() { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

[ "$(id -u)" != "0" ] && error "Root yetkisi gerekli (sudo bash install-agent.sh)"

command -v openssl >/dev/null 2>&1 || error "openssl kurulu değil"

log "LinuxDLP Agent kurulumu başlıyor..."

if ! id -u dlp-agent >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin \
        --comment "LinuxDLP Agent" dlp-agent
    log "dlp-agent kullanıcısı oluşturuldu."
fi

mkdir -p /etc/dlp-agent/certs
mkdir -p /var/lib/dlp-agent
mkdir -p /var/log/dlp-agent

if [ -f "$BINARY_SRC" ]; then
    install -m 755 "$BINARY_SRC" /usr/bin/dlp-agent
    log "Binary kuruldu: /usr/bin/dlp-agent"
else
    error "dlp-agent binary bulunamadı: $BINARY_SRC"
fi

if [ -f "$CONFIG_SRC" ]; then
    install -m 640 -o root -g dlp-agent "$CONFIG_SRC" /etc/dlp-agent/config.ini
    log "Yapılandırma kopyalandı: /etc/dlp-agent/config.ini"
else
    warn "config.ini bulunamadı ($CONFIG_SRC). Varsayılan oluşturuluyor..."
    cat > /etc/dlp-agent/config.ini << 'EOF'
[server]
url = https://dlp-server:8443

[tls]
ca_cert  = /etc/dlp-agent/certs/ca.crt
cert     = /etc/dlp-agent/certs/agent.crt
key      = /etc/dlp-agent/certs/agent.key

[agent]
version   = 1.0.0
data_dir  = /var/lib/dlp-agent
log_dir   = /var/log/dlp-agent

[monitor]
watch_paths   = /home,/tmp,/media,/mnt
exclude_paths = /proc,/sys,/dev
max_file_size_mb = 100

[reporter]
batch_size    = 10
flush_seconds = 5
max_queue_size = 1000
EOF
    chown root:dlp-agent /etc/dlp-agent/config.ini
    chmod 640 /etc/dlp-agent/config.ini
    warn "Lütfen /etc/dlp-agent/config.ini dosyasını düzenleyin!"
fi

if [ -f "$SERVICE_SRC" ]; then
    install -m 644 "$SERVICE_SRC" /lib/systemd/system/dlp-agent.service
else
    cat > /lib/systemd/system/dlp-agent.service << 'EOF'
[Unit]
Description=LinuxDLP Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=dlp-agent
Group=dlp-agent
ExecStart=/usr/bin/dlp-agent --config /etc/dlp-agent/config.ini
Restart=on-failure
RestartSec=10s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/dlp-agent /var/log/dlp-agent
AmbientCapabilities=CAP_NET_RAW CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_RAW CAP_DAC_READ_SEARCH
StandardOutput=journal
StandardError=journal
SyslogIdentifier=dlp-agent

[Install]
WantedBy=multi-user.target
EOF
fi

chown -R dlp-agent:dlp-agent /var/lib/dlp-agent /var/log/dlp-agent
chown root:dlp-agent /etc/dlp-agent
chmod 750 /etc/dlp-agent /var/lib/dlp-agent /var/log/dlp-agent

systemctl daemon-reload
systemctl enable dlp-agent.service

echo ""
echo -e "${GREEN}=== LinuxDLP Agent kurulumu tamamlandı ===${NC}"
echo ""
echo "Sonraki adımlar:"
echo "  1. Sertifikaları kopyalayın:"
echo "       cp ca.crt agent.crt agent.key /etc/dlp-agent/certs/"
echo "       chmod 600 /etc/dlp-agent/certs/*.key"
echo "       chown -R root:dlp-agent /etc/dlp-agent/certs/"
echo ""
echo "  2. Yapılandırmayı kontrol edin:"
echo "       vi /etc/dlp-agent/config.ini"
echo ""
echo "  3. Servisi başlatın:"
echo "       systemctl start dlp-agent"
echo "       systemctl status dlp-agent"
echo ""
echo "  4. Logları izleyin:"
echo "       journalctl -u dlp-agent -f"
