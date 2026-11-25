#!/bin/bash

set -e

# Yerel ortam ayarları (git dışı): scripts/.deploy.env içinde DLP_HOST vb. tanımlanabilir.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SCRIPT_DIR/.deploy.env" ] && . "$SCRIPT_DIR/.deploy.env"

HOST="${DLP_HOST:?DLP_HOST tanımlı değil. Ortam değişkeni olarak verin veya scripts/.deploy.env dosyasında tanımlayın.}"
PORT="${DLP_PORT:-9443}"
BASE="https://${HOST}:${PORT}"
ADMIN_USER="${DLP_USER:-}"
ADMIN_PASS="${DLP_PASS:-}"

log()  { echo -e "\033[1;32m▶ $*\033[0m"; }
info() { echo -e "  \033[0;36m$*\033[0m"; }
err()  { echo -e "\033[1;31m✗ $*\033[0m"; exit 1; }

command -v jq  >/dev/null 2>&1 || err "jq bulunamadı. Kur: apt install jq"
command -v curl >/dev/null 2>&1 || err "curl bulunamadı."

echo ""
echo -e "  \033[1;34mLinuxDLP — Web Arayüzü Girişi\033[0m"
echo -e "  Sunucu: ${BASE}"
echo ""

if [ -z "$ADMIN_USER" ]; then
  read -rp "  Kullanıcı adı: " ADMIN_USER
fi

if [ -z "$ADMIN_PASS" ]; then
  read -rsp "  Şifre: " ADMIN_PASS
  echo
fi

echo ""

# TLS doğrulaması açık: sunucu CA'sı DLP_CA_CERT (varsayılan /etc/dlp-server/certs/ca.crt) ile verilir.
# Doğrulamasız bağlantı yalnızca DLP_INSECURE=1 ile açıkça istenirse (admin parolası gider!).
DLP_CA_CERT="${DLP_CA_CERT:-/etc/dlp-server/certs/ca.crt}"
CURL=(curl -s)
if [ "${DLP_INSECURE:-0}" = "1" ]; then
  echo -e "  \033[1;33mUYARI: DLP_INSECURE=1 — sunucu sertifikası DOĞRULANMIYOR\033[0m"
  CURL+=(-k)
elif [ -f "$DLP_CA_CERT" ]; then
  CURL+=(--cacert "$DLP_CA_CERT")
else
  err "CA sertifikası bulunamadı ($DLP_CA_CERT). DLP_CA_CERT=/yol/ca.crt verin (sunucudan: /etc/dlp-server/certs/ca.crt)."
fi

log "Giriş yapılıyor: ${ADMIN_USER}@${HOST}:${PORT}"

LOGIN_RESP=$("${CURL[@]}" -X POST "${BASE}/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}")

TOKEN=$(echo "$LOGIN_RESP" | jq -r '.access_token // empty')
[ -z "$TOKEN" ] && err "Giriş başarısız. Sunucu yanıtı: $LOGIN_RESP"
info "Token alındı."

AUTH="-H \"Authorization: Bearer ${TOKEN}\""
api() {
  local method="$1"; local path="$2"; local data="$3"
  "${CURL[@]}" -X "$method" "${BASE}${path}" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer ${TOKEN}" \
    ${data:+-d "$data"}
}

log "Mevcut politikalar kontrol ediliyor..."
EXISTING=$(api GET /api/v1/policies)
EXISTING_ID=$(echo "$EXISTING" | jq -r '.[] | select(.name=="Varsayılan DLP Politikaları") | .id // empty' | head -1)

if [ -n "$EXISTING_ID" ]; then
  info "Var olan politika bulundu (id=${EXISTING_ID}), güncelleniyor..."
  METHOD="PUT"
  ENDPOINT="/api/v1/policies/${EXISTING_ID}"
else
  info "Yeni politika oluşturuluyor..."
  METHOD="POST"
  ENDPOINT="/api/v1/policies"
fi

POLICY_JSON=$(cat <<'JSONEOF'
{
  "name": "Varsayılan DLP Politikaları",
  "enabled": true,
  "rules": [
    {
      "id": "tckn-global",
      "type": "clipboard_sensitive",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — Pano"
    },
    {
      "id": "tckn-file",
      "type": "file_transfer",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — Dosya Aktarımı"
    },
    {
      "id": "tckn-network",
      "type": "network_upload",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — Ağ Yüklemesi"
    },
    {
      "id": "tckn-email",
      "type": "email_sensitive",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — E-posta"
    },
    {
      "id": "tckn-print",
      "type": "print_sensitive",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — Yazdırma"
    },
    {
      "id": "tckn-ocr",
      "type": "ocr_sensitive_data",
      "pattern": "\\b[1-9][0-9]{10}\\b",
      "action": "alert",
      "description": "TC Kimlik No — OCR (görüntü)"
    },
    {
      "id": "iban-clipboard",
      "type": "clipboard_sensitive",
      "pattern": "\\bTR[\\s\\-]?[0-9]{2}(?:[\\s\\-]?[0-9]{4}){5}[\\s\\-]?[0-9]{2}\\b",
      "action": "alert",
      "description": "IBAN TR — Pano"
    },
    {
      "id": "iban-file",
      "type": "file_transfer",
      "pattern": "\\bTR[\\s\\-]?[0-9]{2}(?:[\\s\\-]?[0-9]{4}){5}[\\s\\-]?[0-9]{2}\\b",
      "action": "alert",
      "description": "IBAN TR — Dosya"
    },
    {
      "id": "iban-network",
      "type": "network_upload",
      "pattern": "\\bTR[\\s\\-]?[0-9]{2}(?:[\\s\\-]?[0-9]{4}){5}[\\s\\-]?[0-9]{2}\\b",
      "action": "alert",
      "description": "IBAN TR — Ağ"
    },
    {
      "id": "iban-email",
      "type": "email_sensitive",
      "pattern": "\\bTR[\\s\\-]?[0-9]{2}(?:[\\s\\-]?[0-9]{4}){5}[\\s\\-]?[0-9]{2}\\b",
      "action": "alert",
      "description": "IBAN TR — E-posta"
    },
    {
      "id": "credit-card-clipboard",
      "type": "clipboard_sensitive",
      "pattern": "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b",
      "action": "alert",
      "description": "Kredi Kartı — Pano"
    },
    {
      "id": "credit-card-file",
      "type": "file_transfer",
      "pattern": "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b",
      "action": "alert",
      "description": "Kredi Kartı — Dosya"
    },
    {
      "id": "credit-card-email",
      "type": "email_sensitive",
      "pattern": "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b",
      "action": "alert",
      "description": "Kredi Kartı — E-posta"
    },
    {
      "id": "vkn-clipboard",
      "type": "clipboard_sensitive",
      "pattern": "\\b[0-9]{10}\\b",
      "action": "log",
      "description": "VKN (10 hane) — Pano"
    },
    {
      "id": "vkn-file",
      "type": "file_transfer",
      "pattern": "\\b[0-9]{10}\\b",
      "action": "log",
      "description": "VKN (10 hane) — Dosya"
    },
    {
      "id": "usb-connect-all",
      "type": "usb_connect",
      "pattern": ".*",
      "action": "log",
      "description": "USB Bağlantısı — tüm cihazlar logla"
    },
    {
      "id": "usb-transfer-all",
      "type": "usb_transfer",
      "pattern": ".*",
      "action": "alert",
      "description": "USB Dosya Aktarımı — tüm transferler alarm"
    },
    {
      "id": "network-upload-all",
      "type": "network_upload",
      "pattern": ".*",
      "action": "log",
      "description": "Ağ Yüklemesi — dış transferleri logla"
    },
    {
      "id": "screenshot-all",
      "type": "screenshot_attempt",
      "pattern": ".*",
      "action": "alert",
      "description": "Ekran Görüntüsü girişimi"
    },
    {
      "id": "risky-process-all",
      "type": "risky_process",
      "pattern": ".*",
      "action": "alert",
      "description": "Riskli uygulama (tor, proxy, vb.)"
    },
    {
      "id": "email-sent-log",
      "type": "email_sent",
      "pattern": ".*",
      "action": "log",
      "description": "Gönderilen e-postalar — logla"
    },
    {
      "id": "email-sensitive-all",
      "type": "email_sensitive",
      "pattern": ".*",
      "action": "alert",
      "description": "E-posta ile hassas veri — alarm"
    },
    {
      "id": "print-job-log",
      "type": "print_job",
      "pattern": ".*",
      "action": "log",
      "description": "Yazdırma işlemi — logla"
    },
    {
      "id": "print-sensitive-all",
      "type": "print_sensitive",
      "pattern": ".*",
      "action": "alert",
      "description": "Hassas içerik yazdırma — alarm"
    }
  ],
  "exclusions": [
    { "type": "path", "value": "/proc" },
    { "type": "path", "value": "/sys" },
    { "type": "path", "value": "/dev" },
    { "type": "path", "value": "/run" },
    { "type": "pattern", "value": "\\.log$" },
    { "type": "pattern", "value": "\\.tmp$" }
  ]
}
JSONEOF
)

log "Politika sunucuya gönderiliyor (${METHOD} ${ENDPOINT})..."
RESP=$(api "$METHOD" "$ENDPOINT" "$POLICY_JSON")

POLICY_ID=$(echo "$RESP" | jq -r '.id // empty')
if [ -z "$POLICY_ID" ]; then
  err "Politika gönderilemedi. Sunucu yanıtı:\n$RESP"
fi

info "Politika kaydedildi (id=${POLICY_ID})"

echo ""
log "Tamamlandı!"
RULE_COUNT=$(echo "$POLICY_JSON" | jq '.rules | length')
EXCL_COUNT=$(echo "$POLICY_JSON" | jq '.exclusions | length')
info "Politika adı : Varsayılan DLP Politikaları"
info "Kural sayısı : ${RULE_COUNT}"
info "Dışlama sayısı: ${EXCL_COUNT}"
info "Panel        : https://${HOST}:${PORT} → Politikalar"
echo ""
info "Ajanlara push için agent'lar aktifse WebSocket üzerinden otomatik bildirilir."
info "Manuel test: curl -s --cacert ca.crt https://${HOST}:${PORT}/health"
echo ""
