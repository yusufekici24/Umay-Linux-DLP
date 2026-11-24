# LinuxDLP Sunucu (dlp-server) — 1.1.0

Merkezi yönetim sunucusu: ajanların kaydını, politikaları, olay/alarm işlemeyi,
raporlamayı, kimlik doğrulamayı, lisanslamayı ve web yönetim panelini sağlar.
Go ile yazılmıştır, `dlp-server_*.deb` paketi ve `systemd` ile yönetilir.

> Ürün geneli için **[README.md](README.md)**, ajan için **[agent-readme.md](agent-readme.md)**.

---

## 1. Mimari

Sunucu **iki ayrı TLS dinleyici** ile çalışır:

| Dinleyici | Port | Kimlik Doğrulama | Kullanıcı |
|-----------|------|------------------|-----------|
| **Agent API** | 8443/tcp | **mTLS** (istemci sertifikası, TLS 1.3) | Ajanlar |
| **Admin API + Panel** | 9443/tcp | **JWT** (RS256) + TLS | Yöneticiler |

Bu ayrım, ajan trafiği ile yönetici trafiğini birbirinden tamamen izole eder; ajanlar
yönetim API'sine, yöneticiler de mTLS ajan API'sine erişemez.

```
Ajan ──mTLS──> :8443  agentMux   (register, heartbeat, events, policies/stream)
Admin ─JWT───> :9443  adminMux   (auth, agents, policies, alerts, reports, settings, ...)
                         │
        ┌────────────────┼─────────────────┐
   PostgreSQL          Redis            OpenSearch (ops.)
   (GORM)         (kuyruk + cache)      (arama)
                         │
                 Worker havuzu (BLMOVE) → olay işleme, alarm, notifier, SSE yayını
```

**Olay akışı:** Ajan olayı `POST /api/v1/events` ile gönderir → Redis kuyruğuna
alınır → worker havuzu (CPU×2, max 8) **BLMOVE ile güvenilir** çeker (işlenen olay
`processing` listesinde tutulur; çökme sonrası açılışta sahipsiz olaylar geri alınır) →
PostgreSQL'e yazar, kritikse alarm üretir ve **Notifier** ile e-posta/webhook/syslog
tetikler, OpenSearch'e indeksler, SSE ile panele canlı yayınlar. İşlenemeyen olaylar
**dead-letter** kuyruğuna düşer; panelden görülür ve yeniden kuyruğa alınabilir.

**Arka plan işleri:** Saklama süresi süpürücüsü (12 saatte bir; süresi dolan
olay/alarmları siler, `audit_log`'a yazar), canary rollout gözetimi (soak süresi sonunda
otomatik terfi; canary sağlıksızsa durdurma), zamanlı e-posta raporları. `SIGTERM`'de
**graceful shutdown** (uçuştaki isteklere 10 sn süre).

---

## 2. Teknoloji Yığını

| Katman | Seçim |
|--------|-------|
| Dil | Go (net/http, Go 1.22 `ServeMux` desenli router) |
| ORM | GORM + PostgreSQL sürücüsü |
| Önbellek/Kuyruk | go-redis (BLMOVE güvenilir kuyruk + dead-letter) |
| Kimlik | golang-jwt/v5 (RS256), go-ldap, jcmturner/gokrb5 (SPNEGO) |
| WebSocket | gorilla/websocket (politika push + ajan komut kanalı) |
| Lisans | Ed25519 imzalı `.lic` (gömülü doğrulama anahtarı) |
| Arama | OpenSearch Go istemcisi (opsiyonel) |
| Web Paneli | React + Vite + Tailwind (derlenip `server/web/dist`'ten servis edilir) |

---

## 3. Kurulum (DEB)

### 3.1 Bağımlılıklar ve İlk Hazırlık

```bash
sudo ./scripts/install-server.sh
```

Bu script: PostgreSQL ve Redis'i kurar/yapılandırır, (opsiyonel) OpenSearch kurar,
sunucu TLS sertifikaları ve internal CA üretir, JWT anahtar çiftini oluşturur, rastgele
güçlü parolalar üretip `/etc/dlp-server/config.env` içine yazar.

### 3.2 Paketi Kur

```bash
sudo dpkg -i dlp-server_<sürüm>_amd64.deb
sudo systemctl enable --now dlp-server
sudo journalctl -u dlp-server -f      # genel log
sudo cat /var/lib/dlp-server/initial-admin-password   # ilk admin parolası (girişten sonra silin)
```

### 3.3 Lisans

Panel → **Ayarlar → Lisans** ekranından Ed25519 imzalı `.lic` dosyası yüklenir
(`LICENSE_FILE` env, varsayılan `/var/lib/dlp-server/license.lic`). Lisanssız **demo
modda en fazla 3 ajan** kaydedilebilir. Süresi dolan lisansta mevcut ajanlar çalışmaya
devam eder, yeni enrollment reddedilir. Lisans üretimi: `make license-issue
CUSTOMER=.. EXPIRES=YYYY-AA-GG MAX_AGENTS=..` (bkz. `server/tools/licensegen`).

### 3.4 Yapılandırma

Tüm altyapı yapılandırması `/etc/dlp-server/config.env` (systemd `EnvironmentFile`) ile:

| Değişken | Açıklama |
|----------|----------|
| `AGENT_PORT` / `ADMIN_PORT` | Dinleme portları (vars. 8443 / 9443) |
| `DB_HOST` `DB_PORT` `DB_USER` `DB_PASSWORD` `DB_NAME` `DB_SSLMODE` | PostgreSQL |
| `REDIS_ADDR` `REDIS_PASSWORD` `REDIS_DB` | Redis |
| `JWT_PRIVATE_KEY_PATH` `JWT_PUBLIC_KEY_PATH` | JWT RSA anahtarları |
| `TLS_CA_CERT_PATH` `TLS_CA_KEY_PATH` `TLS_SERVER_CERT_PATH` `TLS_SERVER_KEY_PATH` | Sertifikalar |
| `OPENSEARCH_URL` `OPENSEARCH_USERNAME` `OPENSEARCH_PASSWORD` `OPENSEARCH_INDEX` | Arama (ops.) |
| `OPENSEARCH_SHARDS` (vars. 1) `OPENSEARCH_REPLICAS` (vars. 0) | İndeks ilk oluşturulurken uygulanır; çok düğümlü kümede replika 1 önerilir |
| `WORKER_COUNT` | Worker sayısı (vars. CPU×2, max 8) |
| `ADMIN_PASSWORD_FILE` | İlk admin parolasının yazıldığı 0600 dosya (vars. `/var/lib/dlp-server/initial-admin-password`) |
| `LICENSE_FILE` | Lisans dosyası yolu (vars. `/var/lib/dlp-server/license.lic`) |
| `METRICS_TOKEN` | Prometheus `/metrics` erişim token'ı (boşsa uç kapalı) |
| `WEB_DIR` | Statik panel dizini (vars. `/usr/share/dlp-server/web/dist`) |

> SMTP, webhook, LDAP, Kerberos, maskeleme, saklama süreleri ve zamanlı raporlar gibi
> çalışma-zamanı ayarları **web panelinden** (veritabanında `app_settings`) yönetilir;
> bunlar için yeniden başlatma gerekmez.

---

## 4. API Referansı

### 4.1 Agent API — `:8443`, mTLS zorunlu

| Metot | Yol | Açıklama |
|-------|-----|----------|
| POST | `/api/v1/agents/register` | İlk kayıt (mTLS sertifika serisi → ajan kimliği) |
| POST | `/api/v1/agents/heartbeat` | Canlılık + sağlık verisi + audit hash çıpası |
| POST | `/api/v1/events` | Toplu olay gönderimi (≤100) |
| GET | `/api/v1/policies/active` | Ajana uygulanacak birleşik politika + özellik bayrakları + parmak izleri |
| GET (WS) | `/api/v1/policies/stream` | Politika/bayrak/parmak izi güncelleme + uzaktan komut kanalı |

### 4.2 Admin API — `:9443`, JWT zorunlu (RBAC notlu)

| Metot | Yol | Yetki |
|-------|-----|-------|
| POST | `/api/v1/auth/login` | herkes (rate-limit + brute-force) |
| GET | `/api/v1/auth/pubkey` | herkes (login şifreleme anahtarı) |
| GET | `/api/v1/auth/kerberos` | herkes (SPNEGO ile doğrulanır) |
| GET/POST | `/api/v1/auth/kerberos/status` · `/keytab` | **admin** |
| GET/POST | `/api/v1/license` | durum: tüm roller, yükleme: **admin** |
| GET | `/api/v1/agents` · `/agents/{id}` · `/agents/{id}/health` · `/agents/revoked` | tüm roller |
| DELETE | `/api/v1/agents/{id}` | **admin** |
| POST | `/api/v1/agents/{id}/restart\|reload\|shutdown\|update\|report-health` · `/restart-all` | **admin** |
| POST | `/api/v1/agents/{id}/revoke\|unrevoke` · GET `/crl.pem` | **admin** / CRL: tüm roller |
| GET/POST | `/api/v1/agents/{id}/quarantine` · `/quarantine/restore\|delete` | **admin** |
| PATCH | `/api/v1/agents/{id}/group` | **admin** |
| GET/POST/PUT/DELETE | `/api/v1/groups...` · `/groups/{id}/agents\|restart\|update` | liste: tüm roller, yazma: **admin** |
| GET/POST | `/api/v1/rollouts` · `/rollouts/{id}/promote\|abort` | liste: tüm roller, yazma: **admin** |
| GET | `/api/v1/events` (sayfalama + `X-Total-Count`) | tüm roller |
| GET (SSE) | `/api/v1/events/stream` | tüm roller (canlı olay akışı) |
| GET/POST | `/api/v1/events/dead-letter` · `/dead-letter/requeue` | durum: tüm roller, requeue: **admin** |
| GET/POST/DELETE | `/api/v1/fingerprints...` | liste: tüm roller, yazma: **admin** |
| GET/POST/PUT/DELETE | `/api/v1/policies...` | liste: tüm roller, yazma: **admin** |
| GET/POST/PATCH | `/api/v1/alerts` · `/alerts/{id}/acknowledge\|email\|triage\|comments` | tüm roller |
| POST | `/api/v1/notify/test-email` · `/test-webhook` | **admin** |
| GET/POST/PATCH/DELETE | `/api/v1/users...` | **admin** |
| GET/POST/PUT/DELETE | `/api/v1/rbac/roles...` · GET `/api/v1/me` | roller: **admin**, `/me`: tüm roller |
| GET/PATCH | `/api/v1/settings` · `/settings/{key}` | **admin** |
| POST/GET | `/api/v1/ldap/test\|users\|import\|sync` | **admin** |
| GET | `/api/v1/reports/...` (dashboard, summary, by-rule, by-group, sensitive-types, user-risk, agent-detail, rule-detail, activity, export) | tüm roller / compliance **admin** |
| GET | `/api/v1/search` | **admin** (tam veri görünürlüğü) |
| GET | `/api/v1/audit` | tüm roller |
| POST/GET/DELETE | `/api/v1/enrollment/tokens...` | **admin** |
| GET/POST | `/api/v1/agent/download` · `/package/info` · `/token/regenerate` | **admin** |
| GET | `/api/v1/version` · `/health` · `/api/v1/health/detailed` | sürüm/health: herkes, detaylı: JWT |
| GET | `/api/v1/performance` | **admin** — performans/kapasite raporu |
| GET | `/metrics` | statik token (`METRICS_TOKEN`) — Prometheus |

---

## 5. Kimlik Doğrulama ve Yetkilendirme

**Yöntemler (sıra ile denenir):** Yerel (bcrypt) → LDAP/AD → Kerberos/SPNEGO.

- **JWT:** RS256, 15 dk access + 7 gün refresh; imzalama internal RSA anahtarı ile.
- **Login gizliliği:** İstemci `/api/v1/auth/pubkey`'den aldığı RSA anahtarıyla kimlik
  bilgilerini **RSA-OAEP** ile şifreler (`{enc}`). Burp gibi proxy'lerde düz parola
  görünmez. Bu TLS'in yerine değil, üstüne ek katmandır. Düz gönderim geriye dönük desteklenir.
- **Kerberos/SPNEGO:** Keytab web panelinden (base64, şifreli saklanır) yüklenir, sıcak
  devreye girer; kapalıyken yerel/LDAP girişini etkilemez. Realm/SPN panelden ayarlanır.
- **LDAP/AD:** Bağlantı testi, kullanıcı arama/içe aktarma ve grup senkronu panelden.
- **RBAC:** `admin` (tam yetki), `analyst` (izleme + raporlama), `viewer` (salt okuma)
  + panelden tanımlanabilen **özel roller** (`/api/v1/rbac/roles`). Arama,
  kullanıcı/ayar/politika yönetimi ve uzaktan ajan komutları yalnızca **admin**.

---

## 6. Politika Motoru

- **Kapsam önceliği:** Ajan-özgü > Grup > Global. Bir ajan; global + ait olduğu grubun +
  kendine özgü politikalarının **birleşimini** alır (`/policies/active`).
- **Kural alanları:** tip (event türü), regex desen (RE2), aksiyon, açıklama, kategori, etiket.
- **Aksiyonlar:** `log` (kaydet) · `alert` (alarm) · `block` (dosya olaylarında karantina; diğer kanallarda yalnızca rapor) ·
  `notify` (kullanıcı bildirimi) · `justify` (kullanıcıdan gerekçe iste).
- **Hazır set:** İlk kurulumda **21 kurallı KVKK & güvenlik politika seti** otomatik yüklenir
  (TCKN, kredi kartı, IBAN, SSH/PEM anahtar, sağlık verisi, bordro, kaynak kod sızıntısı vb.).
  Operatörün politikası varsa ezilmez. Panelde ek **şablonlar** (KVKK, PCI, kaynak kodu,
  gizli belge, sızıntı) hazır gelir.
- **Doküman parmak izi:** Panele yüklenen belgelerden (docx/pdf/rtf/xlsx) bulanık parmak
  izi çıkarılır ve ajanlara dağıtılır; tam ve kısmi kopyalar istemcide tespit edilir.
- **Özellik bayrakları:** USB izleme, komut denetimi gibi modüller panelden aç/kapa;
  değişiklik WS ile anında tüm ajanlara yayılır ve ajanda kalıcı saklanır.
- **Push:** Politika/bayrak/parmak izi değişince bağlı ajanlara WebSocket ile "yenile"
  sinyali gider.

---

## 7. Bildirim (Notifier)

DB ayarlarından **canlı** okunur (yeniden başlatma gerekmez):

- **E-posta (SMTP):** Şifreleme `none/starttls/tls`, kimlik `none` (IP relay) veya `plain`
  (kullanıcı/şifre). Kritik alarmda otomatik gönderilir. **Konu + gövde şablonu** yalnızca
  admin tarafından düzenlenir; `{{severity}} {{type_label}} {{hostname}} {{matched_value}}
  {{rule_description}}` gibi placeholder'lar desteklenir.
- **Zamanlı raporlar:** Panelden yapılandırılan periyotlarla özet e-posta raporu gönderilir.
- **Webhook:** Alarmlar JSON olarak hedef URL'ye POST edilir (özel başlık desteği).
- **Syslog / Splunk HEC / QRadar:** SIEM entegrasyonu (başlangıçta yapılandırılır).

---

## 8. Alarm Operasyonu ve Raporlama

- **Triyaj:** Alarmların durumu (açık/inceleniyor/çözüldü...), atanan kişi, çözüm notu ve
  **yorum dizisi** panelden yönetilir (`PATCH /alerts/{id}/triage`, `/comments`).
- **Kullanıcı risk skoru:** UEBA-lite — olay şiddeti ve aksiyona göre ağırlıklı kullanıcı
  risk sıralaması (`/reports/user-risk`).
- **Canlı akış:** Olaylar SSE ile panele gerçek zamanlı düşer (`/events/stream`).
- **Raporlar:** Dashboard, kural/grup/hassas-veri-türü kırılımları, ajan ve kural detay
  raporları, kullanıcı etkinliği, uyumluluk (ISO 27001/KVKK) ve CSV dışa aktarım.

---

## 9. Güvenlik Sertleştirme (Sunucu)

| Kontrol | Uygulama |
|---------|----------|
| HTTP başlıkları | HSTS (preload), CSP, X-Frame-Options DENY, COOP/CORP, Permissions-Policy, nosniff |
| Bilgi sızıntısı | `Server` başlığı maskeli, generic hata mesajları, build bilgisi yalnızca admin'e |
| Brute-force | IP başına 10 hatada 15 dk kilit; login 5/60sn rate-limit |
| Rate-limit | **Global API: IP başına 600/dk** (tüm `/api/`); yazma uçları 60/dk; arama 30/dk. IP tespiti güvenilir proxy listesiyle (`X-Forwarded-For` spoof'a kapalı) |
| İstek çözme | **Sıkı JSON decode**: `Content-Type: application/json` zorunlu, gövde 1 MiB sınırlı, gövde sonrası fazladan veri reddi — tüm create/update uçlarında |
| Kaynak tavanları | **Mutlak üst sınırlar**: grup 1000, politika 2000, kullanıcı 1000, rol 200, enrollment token 1000 — çöp kayıt birikimi kalıcı engellenir (aşımda 409) |
| Girdi doğrulama | UUID/enum/uzunluk/format; kontrol karakteri ayıklama; JSON dizi boyut/öğe sınırları; arama girdisi sanitizasyonu |
| SQLi | GORM parametreli sorgular; sabit/whitelist sıralama; raw query'ler parametreli; LDAP filtre escape |
| Mantıksal | IDOR'a karşı UUID kontrolü, admin rol kilidi, self-delete koruması, mass-assignment whitelist |
| Uzaktan komut | Tüm ajan komutlarına `command_id` + `issued_at`; güncellemede Ed25519 imza + SHA-256 + hedef sürüm **zorunlu** (fail-closed) |
| Ajan bütünlüğü | Heartbeat'teki audit hash çıpası saklı değerle kıyaslanır; gerileme/uyumsuzlukta kritik alarm (`agent_audit_anomaly`) |
| DoS | İstek gövdesi sınırı (admin 1MB, agent 10MB), worker kuyruğu + dead-letter, rate-limit, graceful shutdown |

---

## 10. Ölçeklendirme

- **Yatay olay işleme:** Redis kuyruğu + worker havuzu; 50–3000 istemci hedeflenir.
- **Arama:** Yüksek hacimde OpenSearch devreye alınır; kapalıyken PostgreSQL ile çalışır.
- **Canary rollout:** Ajan sürüm yükseltmeleri önce canary grubuna gider; soak süresi
  sonunda sağlıklıysa otomatik terfi, değilse dağıtım durdurulur.
- **Durum:** Sunucu durumsuzdur (oturum/rate-limit Redis'te); önüne yük dengeleyici
  konabilir (TLS sonlandırma ve gerçek IP için `X-Forwarded-For` güvenilir proxy listesiyle).
- Çok düğümlü kurulum için: [Dağıtım Topolojisi](docs/TOPOLOGY.md) ve
  `scripts/cluster-install.sh`.

---

## 11. Veritabanı Şeması (Özet)

`agent_groups` · `agents` · `events` · `policies` · `alerts` · `alert_comments` ·
`audit_log` · `admin_users` · `admin_roles` · `app_settings` · `enrollment_tokens` ·
`revoked_certs` · `file_fingerprints` · `rollouts` (GORM `AutoMigrate` ile yönetilir).

---

## 12. Operasyon

```bash
systemctl status dlp-server
journalctl -u dlp-server -f
curl -sk https://localhost:9443/health           # canlılık
# Detaylı sağlık (JWT): /api/v1/health/detailed → DB, Redis, OpenSearch, worker (+dead-letter), runtime
# Prometheus: /metrics (METRICS_TOKEN ile)
```

**Yedekleme:** `pg_dump` (PostgreSQL) + `/etc/dlp-server` (config, sertifikalar,
anahtarlar) + `/var/lib/dlp-server/license.lic`.
**Saklama:** Olay/alarm saklama süreleri panelden ayarlanır ve **otomatik uygulanır**
(12 saatte bir süpürme; ISO 27001 için ≥365 gün önerilir).

### Performans ve kapasite ekranı (panel → Sistem → Performans, admin)

`GET /api/v1/performance` ham metriklerin yanında bir **değerlendirme listesi**
döndürür: her bulgu için seviye (ok/info/warn/critical), ne olduğu ve ne yapılması
gerektiği. Ekran şu soruları sayıya bağlar:

- **OpenSearch ne kadar yoğun?** Küme sağlığı, indeksleme/arama hızı ve gecikmesi,
  düğüm başına JVM heap · CPU · disk, thread pool kuyruk/red sayaçları.
- **Shard'lar dolu mu?** Shard başına boyut (50 GB yumuşak sınır) ve belge sayısı
  (Lucene'in ~2,1 milyar sert sınırı) doluluk yüzdesiyle; mevcut olay hızıyla
  sınıra kalan gün projeksiyonu.
- **Arama kopyası eksik mi?** PostgreSQL olay sayısı ile indeks belge sayısı
  karşılaştırılır. İndekste **eksik** belge kalıcı indeksleme kaybını, **fazla**
  belge saklama süpürmesinin indekse henüz ulaşmadığını gösterir.
- **Filebeat gerekli mi?** Hayır. Olay hattı `ajan → HTTPS → Redis kuyruğu →
  worker → PostgreSQL + OpenSearch` şeklindedir; taşınacak bir log dosyası yoktur
  ve Filebeat'in dayanıklı tampon rolünü Redis kuyruğu + processing listesi +
  dead-letter zaten üstlenir. İndeksleme hataları da yeniden deneme takvimine
  alındığı için taşıma katmanında kapatılacak bir boşluk kalmaz.

**İndeksleme yeniden denemesi (1.1.1):** Olay önce PostgreSQL'e yazılır, sonra
indekslenir. İndeksleme hatası olayı düşürmez; olayın kimliği Redis'te bir
yeniden deneme takvimine (`dlp:events:index:retry`, ZSET) alınır ve üstel geri
çekilmeyle (30 sn → 30 dk, en fazla 6 deneme) tekrar denenir. Yeniden denemede
kayıt PostgreSQL'den okunur — akış sunucu yeniden başlasa da sürer ve saklama
süresi dolup silinmiş olay yanlışlıkla indekslenmez. Denemeleri tükenen olaylar
`dlp:events:index:dead` listesine alınır; `POST /api/v1/events/index-dead-letter/requeue`
ile yeniden takvime konur.

**Saklama ve arama indeksi (1.1.1):** Süpürücü aynı kesim tarihini OpenSearch
indeksine de uygular (`_delete_by_query`, `conflicts=proceed`, 50.000'lik turlar).
Böylece imha edilen olaylara Arama ekranından erişim kalmaz (ISO 27001 A.5.33)
ve shard gereksiz şişmez. Silme hatası süpürmeyi durdurmaz, bir sonraki turda
tekrar denenir.

**İndeks–veritabanı mutabakatı (`scripts/opensearch-reconcile.sh`):** Saklama
süpürmesi yalnızca **zamana** bakar. Elle silinen kayıtların (panelden silinen
bir ajanın olayları, `db-reset.sh` ile temizlenen test verisi) indeksteki
kopyaları, saklama süresi dolana kadar orada kalır ve Performans ekranında
"indekste fazla" olarak görünür. Bu script farkı **kimlik bazında** kapatır:
indeksteki her belgenin PostgreSQL'de karşılığı olup olmadığına bakar,
olmayanları siler.

```bash
# Sunucuda çalıştırılır. Varsayılan: yalnızca tara, göster, onay iste.
scripts/opensearch-reconcile.sh
scripts/opensearch-reconcile.sh --dry-run                 # asla silme
scripts/opensearch-reconcile.sh --from=2026-07-01 --to=2026-07-31
scripts/opensearch-reconcile.sh --yes --out=/tmp/stale.txt
```

Güvenlik davranışı (hepsi test edilmiştir): PostgreSQL'e erişilemezse veya
`events` tablosu boşsa **hiçbir belge silinmez** — aksi hâlde "hiç olay yok"
sanılıp indeksin tamamı silinebilirdi. Tarama sırasında veritabanı sorgusu
başarısız olursa script o noktada durur; kısmi sonuca göre silme yapmaz.
Küme KIRMIZI durumdayken de çalışmaz. Yapılandırma `/etc/dlp-server/config.env`
dosyasından okunur (`--config` ile değiştirilebilir).

Grafiklerin kaynağı `internal/telemetry` içindeki örnekleyicidir: 15 saniyede bir
örnek alır, bellekte son 1 saati tutar (yeniden başlatmada sıfırlanır). OpenSearch
küme sorguları istek başına değil, örnekleme turunda bir kez yapılır.
