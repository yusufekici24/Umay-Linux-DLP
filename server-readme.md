# LinuxDLP Sunucu (dlp-server)

Merkezi yönetim sunucusu: ajanların kaydını, politikaları, olay/alarm işlemeyi,
raporlamayı, kimlik doğrulamayı ve web yönetim panelini sağlar. Go ile yazılmıştır,
`dlp-server_*.deb` paketi ve `systemd` ile yönetilir.

> Ürün geneli için **[readme.md](readme.md)**, ajan için **[agent-readme.md](agent-readme.md)**.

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
                 Worker havuzu (BRPOP) → olay işleme, alarm, notifier
```

**Olay akışı:** Ajan olayı `POST /api/v1/events` ile gönderir → Redis kuyruğuna
alınır → worker havuzu (CPU×2, max 8) kuyruktan çeker → PostgreSQL'e yazar, kritikse
alarm üretir ve **Notifier** ile e-posta/webhook/syslog tetikler, OpenSearch'e indeksler.

---

## 2. Teknoloji Yığını

| Katman | Seçim |
|--------|-------|
| Dil | Go (net/http, Go 1.22 `ServeMux` desenli router) |
| ORM | GORM + PostgreSQL sürücüsü |
| Önbellek/Kuyruk | go-redis |
| Kimlik | golang-jwt/v5 (RS256), go-ldap, jcmturner/gokrb5 (SPNEGO) |
| WebSocket | gorilla/websocket (politika push + ajan komut kanalı) |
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
sudo journalctl -u dlp-server -f      # ilk açılışta admin parolası buraya yazılır
```

### 3.3 Yapılandırma

Tüm altyapı yapılandırması `/etc/dlp-server/config.env` (systemd `EnvironmentFile`) ile:

| Değişken | Açıklama |
|----------|----------|
| `AGENT_PORT` / `ADMIN_PORT` | Dinleme portları (vars. 8443 / 9443) |
| `DB_HOST` `DB_PORT` `DB_USER` `DB_PASSWORD` `DB_NAME` `DB_SSLMODE` | PostgreSQL |
| `REDIS_ADDR` `REDIS_PASSWORD` `REDIS_DB` | Redis |
| `JWT_PRIVATE_KEY_PATH` `JWT_PUBLIC_KEY_PATH` | JWT RSA anahtarları |
| `TLS_CA_CERT_PATH` `TLS_CA_KEY_PATH` `TLS_SERVER_CERT_PATH` `TLS_SERVER_KEY_PATH` | Sertifikalar |
| `OPENSEARCH_URL` `OPENSEARCH_USERNAME` `OPENSEARCH_PASSWORD` `OPENSEARCH_INDEX` | Arama (ops.) |
| `WORKER_COUNT` | Worker sayısı (vars. CPU×2, max 8) |
| `WEB_DIR` | Statik panel dizini (vars. `/usr/share/dlp-server/web/dist`) |

> SMTP, webhook, LDAP, Kerberos ve maskeleme gibi çalışma-zamanı ayarları **web panelinden**
> (veritabanında `app_settings`) yönetilir; bunlar için yeniden başlatma gerekmez.

---

## 4. API Referansı

### 4.1 Agent API — `:8443`, mTLS zorunlu

| Metot | Yol | Açıklama |
|-------|-----|----------|
| POST | `/api/v1/agents/register` | İlk kayıt (mTLS sertifika serisi → ajan kimliği) |
| POST | `/api/v1/agents/heartbeat` | Canlılık + sağlık verisi |
| POST | `/api/v1/events` | Toplu olay gönderimi (≤100) |
| GET | `/api/v1/policies/active` | Ajana uygulanacak birleşik politika (global+grup+ajan) |
| GET (WS) | `/api/v1/policies/stream` | Politika güncelleme + uzaktan komut kanalı |

### 4.2 Admin API — `:9443`, JWT zorunlu (RBAC notlu)

| Metot | Yol | Yetki |
|-------|-----|-------|
| POST | `/api/v1/auth/login` | herkes (rate-limit + brute-force) |
| GET | `/api/v1/auth/pubkey` | herkes (login şifreleme anahtarı) |
| GET | `/api/v1/auth/kerberos` | herkes (SPNEGO ile doğrulanır) |
| GET/POST | `/api/v1/auth/kerberos/status` · `/keytab` | **admin** |
| GET | `/api/v1/agents` · `/agents/{id}` · `/agents/{id}/health` | tüm roller |
| POST | `/api/v1/agents/{id}/restart\|reload\|shutdown\|update` · `/restart-all` | **admin** |
| PATCH | `/api/v1/agents/{id}/group` | **admin** |
| GET/POST/PUT/DELETE | `/api/v1/groups...` · `/groups/{id}/agents\|restart\|update` | liste: tüm roller, yazma: **admin** |
| GET | `/api/v1/events` | tüm roller |
| GET/POST/PUT/DELETE | `/api/v1/policies...` | liste: tüm roller, yazma: **admin** |
| GET | `/api/v1/alerts` · POST `/alerts/{id}/acknowledge\|email` | tüm roller |
| POST | `/api/v1/notify/test-email` · `/test-webhook` | **admin** |
| GET/POST/PATCH/DELETE | `/api/v1/users...` | **admin** |
| GET/PATCH | `/api/v1/settings` | **admin** |
| GET | `/api/v1/reports/...` (dashboard, by-rule, by-group, sensitive-types, compliance) | tüm roller / compliance **admin** |
| GET | `/api/v1/search` | **admin** (tam veri görünürlüğü) |
| GET | `/api/v1/audit` | tüm roller |
| POST/GET/DELETE | `/api/v1/enrollment/tokens...` | **admin** |

---

## 5. Kimlik Doğrulama ve Yetkilendirme

**Yöntemler (sıra ile denenir):** Yerel (bcrypt) → LDAP/AD → Kerberos/SPNEGO.

- **JWT:** RS256, 15 dk access + 7 gün refresh; imzalama internal RSA anahtarı ile.
- **Login gizliliği:** İstemci `/api/v1/auth/pubkey`'den aldığı RSA anahtarıyla kimlik
  bilgilerini **RSA-OAEP** ile şifreler (`{enc}`). Burp gibi proxy'lerde düz parola
  görünmez. Bu TLS'in yerine değil, üstüne ek katmandır. Düz gönderim geriye dönük desteklenir.
- **Kerberos/SPNEGO:** Keytab web panelinden (base64, şifreli saklanır) yüklenir, sıcak
  devreye girer; kapalıyken yerel/LDAP girişini etkilemez. Realm/SPN panelden ayarlanır.
- **RBAC:** `admin` (tam yetki), `analyst` (izleme + raporlama), `viewer` (salt okuma).
  Arama, kullanıcı/ayar/politika yönetimi ve uzaktan ajan komutları yalnızca **admin**.

---

## 6. Politika Motoru

- **Kapsam önceliği:** Ajan-özgü > Grup > Global. Bir ajan; global + ait olduğu grubun +
  kendine özgü politikalarının **birleşimini** alır (`/policies/active`).
- **Kural alanları:** tip (event türü), regex desen (RE2), aksiyon, açıklama, kategori, etiket.
- **Aksiyonlar:** `log` (kaydet) · `alert` (alarm) · `block` (engelle/karantina) · `notify` (kullanıcı bildirimi).
- **Hazır set:** İlk kurulumda **21 kurallı KVKK & güvenlik politika seti** otomatik yüklenir
  (TCKN, kredi kartı, IBAN, SSH/PEM anahtar, sağlık verisi, bordro, kaynak kod sızıntısı vb.).
  Operatörün politikası varsa ezilmez.
- **Push:** Politika değişince bağlı ajanlara WebSocket ile "yenile" sinyali gider.

---

## 7. Bildirim (Notifier)

DB ayarlarından **canlı** okunur (yeniden başlatma gerekmez):

- **E-posta (SMTP):** Şifreleme `none/starttls/tls`, kimlik `none` (IP relay) veya `plain`
  (kullanıcı/şifre). Kritik alarmda otomatik gönderilir. **Konu + gövde şablonu** yalnızca
  admin tarafından düzenlenir; `{{severity}} {{type_label}} {{hostname}} {{matched_value}}
  {{rule_description}}` gibi placeholder'lar desteklenir.
- **Webhook:** Alarmlar JSON olarak hedef URL'ye POST edilir (özel başlık desteği).
- **Syslog / Splunk HEC / QRadar:** SIEM entegrasyonu (başlangıçta yapılandırılır).

---

## 8. Güvenlik Sertleştirme (Sunucu)

| Kontrol | Uygulama |
|---------|----------|
| HTTP başlıkları | HSTS (preload), CSP, X-Frame-Options DENY, COOP/CORP, Permissions-Policy, nosniff |
| Bilgi sızıntısı | `Server` başlığı maskeli, generic hata mesajları, build bilgisi yalnızca admin'e |
| Brute-force | IP başına 10 hatada 15 dk kilit; login 5/60sn rate-limit |
| Girdi doğrulama | UUID/enum/uzunluk/format; arama girdisi sanitizasyonu |
| SQLi | GORM parametreli sorgular; sabit/whitelist sıralama; raw query'ler parametreli |
| Mantıksal | IDOR'a karşı UUID kontrolü, admin rol kilidi, self-delete koruması, mass-assignment whitelist |
| DoS | İstek gövdesi sınırı (admin 1MB, agent 10MB), worker kuyruğu, rate-limit |

---

## 9. Ölçeklendirme

- **Yatay olay işleme:** Redis kuyruğu + worker havuzu; 50–3000 istemci hedeflenir.
- **Arama:** Yüksek hacimde OpenSearch devreye alınır; kapalıyken PostgreSQL ile çalışır.
- **Durum:** Sunucu durumsuzdur (oturum/rate-limit Redis'te); önüne yük dengeleyici
  konabilir (TLS sonlandırma ve gerçek IP için `X-Forwarded-For` güvenilir proxy listesiyle).

---

## 10. Veritabanı Şeması (Özet)

`agent_groups` · `agents` · `events` · `policies` · `alerts` · `audit_log` ·
`admin_users` · `app_settings` · `enrollment_tokens` (GORM `AutoMigrate` ile yönetilir).

---

## 11. Operasyon

```bash
systemctl status dlp-server
journalctl -u dlp-server -f
curl -sk https://localhost:9443/health           # canlılık
# Detaylı sağlık (JWT): /api/v1/health/detailed → DB, Redis, OpenSearch, worker, runtime
```

**Yedekleme:** `pg_dump` (PostgreSQL) + `/etc/dlp-server` (config, sertifikalar, anahtarlar).
**Saklama:** Olay/alarm saklama süreleri panelden ayarlanır (ISO 27001 için ≥365 gün önerilir).
