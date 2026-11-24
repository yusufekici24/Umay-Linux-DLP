#!/bin/bash
#
# dlp-backup.sh — LinuxDLP sunucu şifreli yedeği (O23).
#
# İçerik (tek arşiv, SHA-256 + şifreli):
#   db.dump  PostgreSQL pg_dump -Fc (DB adı/kullanıcı/parola config.env'den)
#   conf/    /etc/dlp-server  (config.env, sertifikalar, ara CA anahtarı)
#   data/    /var/lib/dlp-server (secret.key, lisans/control dosyaları, crl)
# KÖK CA anahtarı (certs/ca.key) varsayılan olarak ARŞİVE KONMAZ: çevrimdışı
# saklanmalıdır (docs/FELAKET-KURTARMA.md). Zorla dahil etmek için
# BACKUP_INCLUDE_ROOT_CA_KEY=1.
# Redis yedeklenmez: kuyruk geçicidir (olaylar PostgreSQL'e yazılır; AOF zaten
# açık) ve kaybı yalnızca uçuştaki işi etkiler.
#
# Şifreleme: BACKUP_AGE_RECIPIENT (age public key) + `age` kuruluysa age;
# aksi halde openssl enc -aes-256-cbc -pbkdf2 -iter 600000 ve parola dosyası
# BACKUP_PASSPHRASE_FILE (0600; parola argv'de görünmez). İkisi de yoksa
# yedek ALINMAZ (düz metin yedek yazılmaz).
#
# Ayarlar (ortam değişkeni ya da /etc/dlp-server/backup.conf, KEY=VALUE):
#   BACKUP_DIR=/var/backups/dlp          BACKUP_RETENTION_DAYS=14
#   BACKUP_AGE_RECIPIENT=age1...         BACKUP_PASSPHRASE_FILE=/etc/dlp-server/backup.pass
#   BACKUP_OPENSEARCH_SNAPSHOT=0|1       BACKUP_OPENSEARCH_REPO=dlp-backup
#   BACKUP_OPENSEARCH_USERNAME / BACKUP_OPENSEARCH_PASSWORD_FILE (snapshot yetkili kullanıcı)
set -euo pipefail
umask 077

CONF_DIR="${CONF_DIR:-/etc/dlp-server}"
DATA_DIR="${DATA_DIR:-/var/lib/dlp-server}"
ENV_FILE="${ENV_FILE:-$CONF_DIR/config.env}"
BACKUP_CONF="${BACKUP_CONF:-$CONF_DIR/backup.conf}"

log()  { echo "dlp-backup: $*"; }
warn() { echo "dlp-backup: UYARI: $*" >&2; }
die()  { echo "dlp-backup: HATA: $*" >&2; exit 1; }

# conf_get <ANAHTAR>: ortam > backup.conf > varsayılan(yok). Dosya source edilmez.
conf_get() {
    if [ -n "${!1:-}" ]; then printf '%s' "${!1}"; return; fi
    [ -f "$BACKUP_CONF" ] || return 0
    grep -m1 "^$1=" "$BACKUP_CONF" | cut -d= -f2- || true
}
env_get() { grep -m1 "^$1=" "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true; }

# encrypt_stream <hedef-dosya>: stdin'i şifreleyip yazar.
encrypt_stream() {
    local out="$1" rcpt pf
    rcpt=$(conf_get BACKUP_AGE_RECIPIENT)
    if [ -n "$rcpt" ] && command -v age >/dev/null 2>&1; then
        age -r "$rcpt" -o "$out"
        return
    fi
    pf=$(conf_get BACKUP_PASSPHRASE_FILE); pf="${pf:-$CONF_DIR/backup.pass}"
    [ -s "$pf" ] || die "şifreleme anahtarı yok: age + BACKUP_AGE_RECIPIENT ya da parola dosyası ($pf) gerekli. Oluşturma: (umask 077; openssl rand -base64 48 > $pf)"
    [ "$(stat -c %a "$pf")" = "600" ] || die "$pf izni 0600 olmalı"
    openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass "file:$pf" -out "$out"
}

enc_ext() {
    if [ -n "$(conf_get BACKUP_AGE_RECIPIENT)" ] && command -v age >/dev/null 2>&1; then echo age; else echo enc; fi
}

# stage_content <stage-dizini>: db.dump + conf/ + data/ hazırlar.
stage_content() {
    local stage="$1" dbhost dbport dbuser dbname dbpass sslmode
    dbhost=$(env_get DB_HOST); dbport=$(env_get DB_PORT); dbuser=$(env_get DB_USER)
    dbname=$(env_get DB_NAME); dbpass=$(env_get DB_PASSWORD); sslmode=$(env_get DB_SSLMODE)
    [ -n "$dbname" ] && [ -n "$dbuser" ] || die "$ENV_FILE içinde DB_NAME/DB_USER yok"
    # Parola ortamla (argv/ps'te görünmez) verilir.
    PGPASSWORD="$dbpass" PGSSLMODE="${sslmode:-prefer}" \
        "${PG_DUMP_BIN:-pg_dump}" -Fc -h "${dbhost:-localhost}" -p "${dbport:-5432}" \
        -U "$dbuser" -d "$dbname" -f "$stage/db.dump"
    [ -s "$stage/db.dump" ] || die "pg_dump boş çıktı üretti"
    cp -a "$CONF_DIR" "$stage/conf"
    cp -a "$DATA_DIR" "$stage/data"
    rm -f "$stage/conf/backup.pass"   # yedeğin kendi anahtarı yedeğin içine girmesin
    if [ -f "$stage/conf/certs/ca.key" ]; then
        if [ "$(conf_get BACKUP_INCLUDE_ROOT_CA_KEY)" = "1" ]; then
            warn "KÖK CA anahtarı arşive DAHİL EDİLDİ — yedek anahtarını çevrimdışı saklayın"
        else
            rm -f "$stage/conf/certs/ca.key"
            warn "KÖK CA anahtarı (certs/ca.key) arşive konmadı; çevrimdışı yedeğinin alındığından emin olun"
        fi
    fi
}

opensearch_snapshot() {
    local url repo user pwf ca name curlcfg
    url=$(env_get OPENSEARCH_URL); repo=$(conf_get BACKUP_OPENSEARCH_REPO); repo="${repo:-dlp-backup}"
    [ -n "$url" ] || { warn "OPENSEARCH_URL yok, snapshot atlandı"; return 0; }
    user=$(conf_get BACKUP_OPENSEARCH_USERNAME); user="${user:-admin}"
    pwf=$(conf_get BACKUP_OPENSEARCH_PASSWORD_FILE); pwf="${pwf:-$CONF_DIR/opensearch-admin.pass}"
    ca=$(env_get OPENSEARCH_CA_CERT)
    name="dlp-$(date -u +%Y%m%dT%H%M%SZ)"
    curlcfg=$(mktemp)
    [ -s "$pwf" ] && printf 'user = "%s:%s"\n' "$user" "$(cat "$pwf")" > "$curlcfg"
    # Kimlik curl yapılandırması dosyasıyla verilir (argv'de parola yok).
    curl -fsS -K "$curlcfg" ${ca:+--cacert "$ca"} --max-time 3600 -X PUT \
        "$url/_snapshot/$repo/$name?wait_for_completion=true" >/dev/null \
        || { rm -f "$curlcfg"; die "OpenSearch snapshot başarısız (repo '$repo' kayıtlı ve path.repo tanımlı mı?)"; }
    rm -f "$curlcfg"
    log "OpenSearch snapshot alındı: $repo/$name"
}

main() {
    [ "$(id -u)" = "0" ] || [ -n "${DLP_BACKUP_ALLOW_NONROOT:-}" ] || die "root yetkisi gerekli"
    local dir days ts name
    dir=$(conf_get BACKUP_DIR); dir="${dir:-/var/backups/dlp}"
    days=$(conf_get BACKUP_RETENTION_DAYS); days="${days:-14}"
    [[ "$days" =~ ^[0-9]+$ ]] || die "BACKUP_RETENTION_DAYS sayı olmalı"
    install -d -m 700 "$dir"; chmod 700 "$dir"
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    name="dlp-backup-$ts.tar.$(enc_ext)"
    STAGE=$(mktemp -d "$dir/.stage.XXXXXX")
    TMP="$dir/.$name.partial"
    trap 'rm -rf "$STAGE" "$TMP"' EXIT
    trap 'echo "dlp-backup: HATA: satır $LINENO başarısız, yedek ALINAMADI" >&2' ERR

    stage_content "$STAGE"
    date -u +%FT%TZ > "$STAGE/MANIFEST"
    tar -cf - -C "$STAGE" . | encrypt_stream "$TMP"
    [ -s "$TMP" ] || die "şifreli arşiv boş"
    mv "$TMP" "$dir/$name"
    (cd "$dir" && sha256sum "$name" > "$name.sha256")
    chmod 600 "$dir/$name" "$dir/$name.sha256"
    log "yedek yazıldı: $dir/$name ($(stat -c %s "$dir/$name") bayt)"

    [ "$(conf_get BACKUP_OPENSEARCH_SNAPSHOT)" != "1" ] || opensearch_snapshot

    # Eskileri yalnızca YENİ yedek başarıyla yazıldıktan sonra sil.
    find "$dir" -maxdepth 1 -type f -name 'dlp-backup-*' -mtime "+$days" -delete
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
