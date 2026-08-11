#!/bin/bash
#
# opensearch-reconcile.sh — Arama indeksindeki FAZLA belgeleri temizler.
#
# SUNUCUDA çalıştırılır. OpenSearch indeksindeki her belgenin PostgreSQL'de
# karşılığı olup olmadığına bakar; karşılığı OLMAYAN belgeleri siler.
#
# Neden gerekli: saklama süpürücüsü (1.1.1+) süresi dolan belgeleri indeksten
# de siler, ama bu YALNIZCA zamana bakar. Elle silinen kayıtların (örn.
# db-reset.sh ile temizlenen sızma testi çöpü, panelden silinen ajanın
# olayları) indeksteki kopyaları saklama süresi dolana kadar orada kalır.
# Bu script farkı kimlik bazında kapatır.
#
# Güvenlik:
#   • Varsayılan davranış YALNIZCA TARAMA'dır; silme onay ister (veya --yes).
#   • PostgreSQL'e erişilemezse HİÇBİR ŞEY silinmez (fail-closed) — aksi hâlde
#     "hiç olay yok" sanılıp tüm indeks silinebilirdi.
#   • events tablosu boşsa script durur (--allow-empty-db ile zorlanabilir).
#   • Silinecek kimlikler önce bir dosyaya yazılır; istenirse saklanabilir.
#
# Kullanım:
#   scripts/opensearch-reconcile.sh                  # tara, göster, onay iste
#   scripts/opensearch-reconcile.sh --dry-run        # yalnızca tara, asla silme
#   scripts/opensearch-reconcile.sh --yes            # onay sormadan sil
#   scripts/opensearch-reconcile.sh --from=2026-07-01 --to=2026-07-31
#   scripts/opensearch-reconcile.sh --out=/tmp/stale.txt   # kimlik listesini sakla
#   scripts/opensearch-reconcile.sh --config=/etc/dlp-server/config.env
#   scripts/opensearch-reconcile.sh --batch=2000     # tur başına belge sayısı
#
set -euo pipefail

CONFIG_FILE="/etc/dlp-server/config.env"
BATCH=1000
DRY_RUN=false
ASSUME_YES=false
ALLOW_EMPTY_DB=false
FROM_DATE=""
TO_DATE=""
OUT_FILE=""

for arg in "$@"; do
  case "$arg" in
    --config=*)      CONFIG_FILE="${arg#--config=}" ;;
    --batch=*)       BATCH="${arg#--batch=}" ;;
    --from=*)        FROM_DATE="${arg#--from=}" ;;
    --to=*)          TO_DATE="${arg#--to=}" ;;
    --out=*)         OUT_FILE="${arg#--out=}" ;;
    --dry-run)       DRY_RUN=true ;;
    --yes|-y)        ASSUME_YES=true ;;
    --allow-empty-db) ALLOW_EMPTY_DB=true ;;
    -h|--help)
      awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
      exit 0 ;;
    *) echo "Bilinmeyen argüman: $arg" >&2; exit 1 ;;
  esac
done

log()  { echo -e "\033[1;32m▶ $*\033[0m"; }
info() { echo -e "  \033[0;36m$*\033[0m"; }
warn() { echo -e "\033[1;33m! $*\033[0m"; }
err()  { echo -e "\033[1;31m✗ $*\033[0m" >&2; exit 1; }

case "$BATCH" in
  ''|*[!0-9]*) err "--batch sayı olmalı: $BATCH" ;;
esac
[ "$BATCH" -ge 1 ] && [ "$BATCH" -le 10000 ] || err "--batch 1-10000 aralığında olmalı: $BATCH"

for dep in curl jq psql; do
  command -v "$dep" >/dev/null 2>&1 || err "'$dep' bulunamadı. Bu script sunucuda çalıştırılmalıdır."
done

# ── Yapılandırma ────────────────────────────────────────────────────────
[ -f "$CONFIG_FILE" ] || err "Yapılandırma bulunamadı: $CONFIG_FILE
Sunucuda değilseniz --config=... ile yol verin."
# config.env yalnızca KEY=VALUE satırları içerir.
set -a
# shellcheck disable=SC1090
. "$CONFIG_FILE"
set +a

OPENSEARCH_URL="${OPENSEARCH_URL:-}"
[ -n "$OPENSEARCH_URL" ] || err "OPENSEARCH_URL tanımlı değil — bu kurulumda OpenSearch kullanılmıyor, temizlenecek indeks yok."
OS_INDEX="${OPENSEARCH_INDEX:-linuxdlp-events}"
DB_HOST="${DB_HOST:-localhost}"; DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-dlp}";       DB_NAME="${DB_NAME:-linuxdlp}"

CURL_OPTS=(--silent --show-error --max-time 60)
[ "${OPENSEARCH_INSECURE:-false}" = "true" ] && CURL_OPTS+=(--insecure)
[ -n "${OPENSEARCH_CA_CERT:-}" ] && [ -f "${OPENSEARCH_CA_CERT}" ] && CURL_OPTS+=(--cacert "${OPENSEARCH_CA_CERT}")
[ -n "${OPENSEARCH_USERNAME:-}" ] && CURL_OPTS+=(--user "${OPENSEARCH_USERNAME}:${OPENSEARCH_PASSWORD:-}")

os_get()  { curl "${CURL_OPTS[@]}" -X GET  "${OPENSEARCH_URL}$1"; }
os_post() { curl "${CURL_OPTS[@]}" -X POST -H 'Content-Type: application/json' --data-binary "@$2" "${OPENSEARCH_URL}$1"; }

export PGPASSWORD="${DB_PASSWORD:-}"
psql_run() { psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" -qAtX "$@"; }

WORK="$(mktemp -d -t dlp-reconcile-XXXXXX)"
SCROLL_ID=""
cleanup() {
  # Scroll bağlamını serbest bırak (küme belleğinde boşuna durmasın).
  if [ -n "$SCROLL_ID" ]; then
    curl "${CURL_OPTS[@]}" -X DELETE -H 'Content-Type: application/json' \
      -d "{\"scroll_id\":\"${SCROLL_ID}\"}" "${OPENSEARCH_URL}/_search/scroll" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# ── Ön kontroller (fail-closed) ─────────────────────────────────────────
log "Bağlantılar doğrulanıyor"

os_get "/_cluster/health" > "$WORK/health.json" 2>/dev/null \
  || err "OpenSearch'e erişilemedi: ${OPENSEARCH_URL}"
OS_STATUS="$(jq -r '.status // empty' < "$WORK/health.json")"
[ -n "$OS_STATUS" ] || err "OpenSearch yanıtı beklenmedik:\n$(head -c 300 "$WORK/health.json")"
info "OpenSearch erişilebilir (küme durumu: ${OS_STATUS})"
[ "$OS_STATUS" = "red" ] && err "Küme KIRMIZI durumda. Silme yapılmaz — önce kümeyi onarın."

os_get "/${OS_INDEX}/_count" > "$WORK/count.json" 2>/dev/null || true
OS_DOCS="$(jq -r '.count // empty' < "$WORK/count.json" 2>/dev/null || true)"
[ -n "$OS_DOCS" ] || err "'${OS_INDEX}' indeksi okunamadı. İndeks yoksa temizlenecek belge de yoktur."
info "İndeks: ${OS_INDEX} — ${OS_DOCS} belge"

PG_OK="$(psql_run -c "SELECT 1" 2>/dev/null || true)"
[ "$PG_OK" = "1" ] || err "PostgreSQL'e erişilemedi (${DB_USER}@${DB_HOST}:${DB_PORT}/${DB_NAME}).
Erişim doğrulanamadan HİÇBİR belge silinmez."
PG_EVENTS="$(psql_run -c "SELECT count(*) FROM events" 2>/dev/null || true)"
case "$PG_EVENTS" in
  ''|*[!0-9]*) err "events tablosu okunamadı. Silme yapılmaz." ;;
esac
info "PostgreSQL erişilebilir — events tablosunda ${PG_EVENTS} kayıt"

if [ "$PG_EVENTS" -eq 0 ] && ! $ALLOW_EMPTY_DB; then
  err "events tablosu BOŞ. Bu durumda indeksteki tüm belgeler 'fazla' sayılır ve
indeks tamamen silinirdi. Bunu gerçekten istiyorsanız --allow-empty-db verin."
fi

# ── Tarama ──────────────────────────────────────────────────────────────
# Zaman aralığı verilmişse yalnızca o pencere taranır (büyük indekslerde
# hedefli temizlik için).
RANGE_FILTER='{"match_all":{}}'
SCOPE="tüm indeks"
if [ -n "$FROM_DATE" ] || [ -n "$TO_DATE" ]; then
  BOUNDS=""
  [ -n "$FROM_DATE" ] && BOUNDS="\"gte\":\"${FROM_DATE}\""
  [ -n "$TO_DATE" ]   && BOUNDS="${BOUNDS:+${BOUNDS},}\"lte\":\"${TO_DATE}\""
  RANGE_FILTER="{\"range\":{\"@timestamp\":{${BOUNDS}}}}"
  SCOPE="${FROM_DATE:-başlangıç} → ${TO_DATE:-şimdi}"
fi

cat > "$WORK/query.json" <<EOF
{"size":${BATCH},"_source":false,"sort":["_doc"],"query":${RANGE_FILTER}}
EOF

echo ""
log "İndeks taranıyor (kapsam: ${SCOPE}, tur başına ${BATCH} belge)"

: > "$WORK/stale.txt"
SCANNED=0
STALE=0
UNEXPECTED=0

os_post "/${OS_INDEX}/_search?scroll=5m" "$WORK/query.json" > "$WORK/page.json"
if jq -e '.error' < "$WORK/page.json" >/dev/null 2>&1; then
  err "Arama başarısız:\n$(jq -c '.error.reason // .error' < "$WORK/page.json")"
fi

while : ; do
  SCROLL_ID="$(jq -r '._scroll_id // empty' < "$WORK/page.json")"
  jq -r '.hits.hits[]?._id' < "$WORK/page.json" > "$WORK/ids_raw.txt"
  N="$(wc -l < "$WORK/ids_raw.txt" | tr -d ' ')"
  [ "$N" -eq 0 ] && break
  SCANNED=$((SCANNED + N))

  # Kimlik biçimi doğrulaması: UUID olmayan bir _id beklenmez. Böyle bir şey
  # varsa SİLMİYORUZ — sayıp raporluyoruz (yanlış silme riskine girmeyiz).
  grep -Ei '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' \
    "$WORK/ids_raw.txt" > "$WORK/ids_valid.txt" || true
  VALID_N="$(wc -l < "$WORK/ids_valid.txt" | tr -d ' ')"
  UNEXPECTED=$((UNEXPECTED + N - VALID_N))

  if [ "$VALID_N" -gt 0 ]; then
    sort -u "$WORK/ids_valid.txt" > "$WORK/os_ids.txt"
    # PostgreSQL'de hangileri var? uuid[] ile sorgulanır → birincil anahtar
    # indeksi kullanılır (tablo taraması yapılmaz).
    {
      printf "SELECT id FROM events WHERE id = ANY('{"
      paste -sd, "$WORK/os_ids.txt"
      printf "}'::uuid[]);"
    } > "$WORK/lookup.sql"

    if ! psql_run -f "$WORK/lookup.sql" 2>"$WORK/pg_err.txt" | sort -u > "$WORK/pg_ids.txt"; then
      err "PostgreSQL sorgusu başarısız — silme yapılmadı:\n$(head -c 400 "$WORK/pg_err.txt")"
    fi
    # İndekste olup veritabanında olmayanlar = fazla belgeler.
    comm -23 "$WORK/os_ids.txt" "$WORK/pg_ids.txt" >> "$WORK/stale.txt"
    STALE="$(wc -l < "$WORK/stale.txt" | tr -d ' ')"
  fi

  printf "\r  \033[0;36mtaranan: %-10s fazla: %-10s\033[0m" "$SCANNED" "$STALE"

  [ -n "$SCROLL_ID" ] || break
  cat > "$WORK/scroll.json" <<EOF
{"scroll":"5m","scroll_id":"${SCROLL_ID}"}
EOF
  curl "${CURL_OPTS[@]}" -X POST -H 'Content-Type: application/json' \
    --data-binary "@$WORK/scroll.json" "${OPENSEARCH_URL}/_search/scroll" > "$WORK/page.json"
done
echo ""

STALE="$(wc -l < "$WORK/stale.txt" | tr -d ' ')"
info "Tarama tamamlandı: ${SCANNED} belge incelendi"
[ "$UNEXPECTED" -gt 0 ] && warn "${UNEXPECTED} belgenin kimliği UUID biçiminde değil — dokunulmadı."

if [ -n "$OUT_FILE" ]; then
  cp "$WORK/stale.txt" "$OUT_FILE"
  info "Fazla belge kimlikleri kaydedildi: ${OUT_FILE}"
fi

echo ""
log "Sonuç"
info "OpenSearch belge sayısı : ${OS_DOCS}"
info "PostgreSQL olay sayısı  : ${PG_EVENTS}"
info "Veritabanında karşılığı OLMAYAN belge: ${STALE}"

if [ "$STALE" -eq 0 ]; then
  echo ""
  info "İndeks veritabanıyla tutarlı. Silinecek belge yok."
  exit 0
fi

echo ""
info "Silinecek belgelerden örnekler (ilk 5):"
head -5 "$WORK/stale.txt" | sed 's/^/    /'

if $DRY_RUN; then
  echo ""
  warn "--dry-run verildi; hiçbir belge silinmedi."
  exit 0
fi

if ! $ASSUME_YES; then
  echo ""
  warn "${STALE} belge '${OS_INDEX}' indeksinden KALICI olarak silinecek."
  info "(Olayların aslı PostgreSQL'de değil — bu belgeler zaten veritabanından silinmiş kayıtlardır.)"
  printf "  Devam etmek için 'evet' yazın: "
  read -r reply
  [ "$reply" = "evet" ] || { info "İptal edildi."; exit 0; }
fi

# ── Silme ───────────────────────────────────────────────────────────────
echo ""
log "Belgeler siliniyor"
DELETED=0
FAILED=0
split -l "$BATCH" "$WORK/stale.txt" "$WORK/chunk_"
for chunk in "$WORK"/chunk_*; do
  awk -v idx="$OS_INDEX" '{printf "{\"delete\":{\"_index\":\"%s\",\"_id\":\"%s\"}}\n", idx, $0}' \
    "$chunk" > "$WORK/bulk.ndjson"
  curl "${CURL_OPTS[@]}" -X POST -H 'Content-Type: application/x-ndjson' \
    --data-binary "@$WORK/bulk.ndjson" "${OPENSEARCH_URL}/_bulk" > "$WORK/bulk_resp.json"

  OK="$(jq '[.items[]?.delete | select(.result == "deleted")] | length' < "$WORK/bulk_resp.json" 2>/dev/null || echo 0)"
  BAD="$(jq '[.items[]?.delete | select(.error != null)] | length' < "$WORK/bulk_resp.json" 2>/dev/null || echo 0)"
  DELETED=$((DELETED + OK))
  FAILED=$((FAILED + BAD))
  if [ "$BAD" -gt 0 ]; then
    warn "$(jq -r '[.items[]?.delete | select(.error != null)][0].error.reason // "bilinmeyen hata"' < "$WORK/bulk_resp.json")"
  fi
  printf "\r  \033[0;36msilinen: %-10s hata: %-6s\033[0m" "$DELETED" "$FAILED"
done
echo ""

# Silmelerin sayımlara yansıması için indeksi tazele.
os_post "/${OS_INDEX}/_refresh" /dev/null >/dev/null 2>&1 || true

echo ""
log "Tamamlandı"
info "Silinen belge : ${DELETED}"
[ "$FAILED" -gt 0 ] && warn "Silinemeyen  : ${FAILED} (indeks salt-okunur olabilir — disk watermark kontrol edin)"

os_get "/${OS_INDEX}/_count" > "$WORK/count2.json" 2>/dev/null || true
NEW_DOCS="$(jq -r '.count // empty' < "$WORK/count2.json" 2>/dev/null || true)"
[ -n "$NEW_DOCS" ] && info "İndekste kalan belge: ${NEW_DOCS} (PostgreSQL: ${PG_EVENTS})"

exit 0
