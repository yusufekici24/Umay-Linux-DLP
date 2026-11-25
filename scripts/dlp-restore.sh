#!/bin/bash
#
# dlp-restore.sh — dlp-backup.sh arşivini geri yükler (O23).
#
# Kullanım:
#   dlp-restore.sh [--yes-i-know] [--identity <age-anahtar-dosyası>] <arşiv>
#
# Adımlar: SHA-256 doğrula -> çöz -> servisi durdur -> mevcut dosyaları
# pre-restore arşivine al -> DB'yi pg_restore --clean --if-exists ile yükle ->
# /etc/dlp-server ve /var/lib/dlp-server'ı yerine koy -> DB parolasını
# config.env ile eşitle -> servisi başlat. Parola dosyası: BACKUP_PASSPHRASE_FILE
# (varsayılan /etc/dlp-server/backup.pass). Yedek GEÇERLİ DB'nin üzerine yazar.
set -euo pipefail
umask 077

CONF_DIR="${CONF_DIR:-/etc/dlp-server}"
DATA_DIR="${DATA_DIR:-/var/lib/dlp-server}"
SERVICE="${SERVICE:-dlp-server}"

log() { echo "dlp-restore: $*"; }
die() { echo "dlp-restore: HATA: $*" >&2; exit 1; }

verify_archive() { # <arşiv>: yanındaki .sha256 ile karşılaştırır
    local a="$1"
    [ -f "$a" ] || die "arşiv yok: $a"
    [ -f "$a.sha256" ] || die "$a.sha256 yok; bütünlük doğrulanamaz"
    (cd "$(dirname "$a")" && sha256sum -c --status "$(basename "$a").sha256") \
        || die "SHA-256 uyuşmuyor: arşiv bozuk ya da değiştirilmiş"
}

decrypt_to_dir() { # <arşiv> <hedef-dizin>
    local a="$1" out="$2" pf
    case "$a" in
        *.age)
            [ -n "${AGE_IDENTITY:-}" ] || die "age arşivi için --identity gerekli"
            age -d -i "$AGE_IDENTITY" "$a" | tar -xpf - -C "$out" ;;
        *.enc)
            pf="${BACKUP_PASSPHRASE_FILE:-$CONF_DIR/backup.pass}"
            [ -s "$pf" ] || die "parola dosyası yok: $pf (BACKUP_PASSPHRASE_FILE)"
            openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:$pf" -in "$a" | tar -xpf - -C "$out" ;;
        *) die "bilinmeyen uzantı (.age/.enc bekleniyor): $a" ;;
    esac
    [ -s "$out/db.dump" ] && [ -d "$out/conf" ] && [ -d "$out/data" ] || die "arşiv içeriği beklenen yapıda değil (yanlış anahtar olabilir)"
}

main() {
    local yes=0 archive="" ts cf
    while [ $# -gt 0 ]; do
        case "$1" in
            --yes-i-know) yes=1 ;;
            --identity)   AGE_IDENTITY="${2:?--identity değer ister}"; shift ;;
            -h|--help)    awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"; exit 0 ;;
            -*)           die "bilinmeyen bayrak: $1" ;;
            *)            archive="$1" ;;
        esac
        shift
    done
    [ -n "$archive" ] || die "arşiv yolu gerekli"
    [ "$(id -u)" = "0" ] || die "root yetkisi gerekli"

    verify_archive "$archive"
    WORK=$(mktemp -d /var/tmp/dlp-restore.XXXXXX)
    trap 'rm -rf "$WORK"' EXIT
    decrypt_to_dir "$archive" "$WORK"
    pg_restore -l "$WORK/db.dump" >/dev/null || die "db.dump geçerli bir pg_dump arşivi değil"
    log "arşiv doğrulandı ve çözüldü ($(cat "$WORK/MANIFEST" 2>/dev/null || echo ?))"

    echo "UYARI: mevcut '$(grep -m1 '^DB_NAME=' "$WORK/conf/config.env" | cut -d= -f2-)' veritabanı, $CONF_DIR ve $DATA_DIR ÜZERİNE YAZILACAK."
    if [ "$yes" != 1 ]; then
        [ -t 0 ] || die "etkileşimsiz ortamda --yes-i-know gerekir"
        read -r -p "Onaylamak için 'linuxdlp' yazın: " c
        [ "$c" = "linuxdlp" ] || die "onay verilmedi, iptal"
    fi

    ts=$(date -u +%Y%m%dT%H%M%SZ)
    systemctl stop "$SERVICE" || true
    # Geri alınabilirlik: mevcut dosyalar kaydedilir (içinde anahtarlar var: 0600).
    tar -czf "/var/backups/dlp-pre-restore-$ts.tar.gz" -C / "${CONF_DIR#/}" "${DATA_DIR#/}" 2>/dev/null \
        && log "mevcut dosyalar: /var/backups/dlp-pre-restore-$ts.tar.gz" || true

    cf="$WORK/conf/config.env"
    local dbname dbuser dbpass
    dbname=$(grep -m1 '^DB_NAME=' "$cf" | cut -d= -f2-); dbuser=$(grep -m1 '^DB_USER=' "$cf" | cut -d= -f2-)
    dbpass=$(grep -m1 '^DB_PASSWORD=' "$cf" | cut -d= -f2-)
    [ -n "$dbname" ] && [ -n "$dbuser" ] || die "config.env içinde DB_NAME/DB_USER yok"

    # Dosyalar önce: aynı arşivden gelen config.env ile DB rolü eşitlenecek.
    mkdir -p "$CONF_DIR" "$DATA_DIR"
    cp -a "$WORK/conf/." "$CONF_DIR/"
    cp -a "$WORK/data/." "$DATA_DIR/"
    id -u dlp-server >/dev/null 2>&1 && chown -R dlp-server:dlp-server "$DATA_DIR" && chmod 750 "$DATA_DIR"

    # Rol/DB yoksa oluştur, parolayı config.env ile eşitle (parola stdin'den).
    if ! sudo -u postgres psql -tA -c "SELECT 1 FROM pg_roles WHERE rolname='$dbuser'" | grep -q 1; then
        echo "CREATE USER \"$dbuser\" WITH PASSWORD '$dbpass';" | sudo -u postgres psql -v ON_ERROR_STOP=1 >/dev/null
    else
        echo "ALTER USER \"$dbuser\" WITH PASSWORD '$dbpass';" | sudo -u postgres psql -v ON_ERROR_STOP=1 >/dev/null
    fi
    sudo -u postgres psql -tA -c "SELECT 1 FROM pg_database WHERE datname='$dbname'" | grep -q 1 \
        || sudo -u postgres psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$dbname\" OWNER \"$dbuser\";" >/dev/null
    # --role: nesneler dlp rolüne ait olur; stdin ile verildiği için postgres dosyaya erişimi gerekmez.
    # shellcheck disable=SC2024  # yönlendirme bilerek root tarafından okunur
    sudo -u postgres pg_restore --clean --if-exists --no-owner --role="$dbuser" \
        --single-transaction -d "$dbname" < "$WORK/db.dump"
    log "veritabanı geri yüklendi"

    systemctl start "$SERVICE"
    sleep 2
    systemctl is-active --quiet "$SERVICE" || die "servis başlamadı: journalctl -u $SERVICE -n 30"
    log "servis çalışıyor"
    log "TAMAM. Kök CA anahtarı arşivde yoktu: gerekiyorsa certs/ca.key'i çevrimdışı yedekten geri koyun."
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
