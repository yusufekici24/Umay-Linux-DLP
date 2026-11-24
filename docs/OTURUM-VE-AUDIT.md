# Panel oturumu ve audit bütünlüğü (Faz 2)

## Oturum (O16)
- Refresh token yalnızca `dlp_refresh` çerezinde: `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth`. JSON yanıtta dönmez.
- Access token (15 dk) JSON'da döner ve web'de **yalnızca bellekte** tutulur (localStorage yok). Gerekçe: Authorization başlığıyla gittiği için
  CSRF yüzeyi yok; XSS en fazla açık sekmedeki kısa ömürlü token'ı kullanabilir, kalıcı çalamaz. Sayfa yenilenince refresh çerezi ile yeniden alınır.
- `/auth/refresh` ve `/auth/logout`: `Sec-Fetch-Site` (same-origin/none) ya da `Origin` host'u istek host'una (veya `X-Forwarded-Host`) eşit değilse 403.
- Geçiş: refresh gövdedeki `refresh_token` da kabul edilir (1.2.x boyunca; 1.3'te kaldırılacak). Web açılışta eski `dlp_token`/`dlp_refresh` localStorage anahtarlarını siler.

## SSE
`POST /api/v1/events/stream-ticket` (JWT, events/dashboard) -> 30 sn, tek kullanımlık, kullanıcıya bağlı bilet (bellek içi; tek sunucu süreci).
`GET /api/v1/events/stream?ticket=...` yalnızca bileti kabul eder. Akış kullanıcı id'siyle tutulur: logout'ta kapanır; 30 sn'de bir guard kontrolüyle
pasif/`tokens_valid_after` ilerlemiş kullanıcı kopar (guard önbelleği 30 sn, toplam <=60 sn).

## Audit hash zinciri
- `audit_logs.prev_hash` + `hash` (SHA-256). Kanonik: `v1`, id, zaman (UTC, `2006-01-02T15:04:05.000000Z`), actor_type, actor_id, action, resource,
  resource_id, details, ip, prev_hash; her alan `strconv.Quote`'lu, `\n` ile birleşik (`models.AuditCanonical`).
- Yazım GORM `BeforeCreate/AfterCreate` kancalarında (`AuditLog` yaratan her yer, worker'lar dahil): PostgreSQL `pg_advisory_xact_lock` altında önceki hash'li kaydın hash'i alınır.
- `GET /api/v1/audit/verify` (yalnız admin): zinciri baştan doğrular; `{ok, checked, broken_id, reason}`.
- Göç: mevcut kayıtlar hash'siz kalır. Zincir, ilk açılışta yazılan `audit.chain_start` kaydıyla başlar (`prev_hash="genesis"`); hash'siz kayıtlar yalnız zincir başından ÖNCE kabul edilir.
- Retention audit kaydı silerse (şu an silmiyor): silinen son kaydın `hash` değeri aynı işlemde `app_settings` anahtarı `audit_chain_anchor`'a yazılmalı; doğrulama ve yeni zincir başı bu değeri `genesis` yerine kullanır.
- Sınır: zincirin SONUNDAKİ kayıtların silinmesi tek başına tespit edilemez (dış çapa/imzalı kontrol noktası gerekir).
