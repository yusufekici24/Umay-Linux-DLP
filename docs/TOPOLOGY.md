# LinuxDLP — Dağıtım Topolojisi

Bu doküman LinuxDLP'nin tek-node'dan 4-node'a kadar ölçeklenebilen kurulum
topolojilerini, bileşenleri, portları ve veri akışını tanımlar.

İnteraktif kurulum scripti: [`scripts/cluster-install.sh`](../scripts/cluster-install.sh)

---

## 1. Bileşenler ve Roller

| Bileşen        | Görev                                              | Çalıştığı düğüm rolü |
|----------------|----------------------------------------------------|----------------------|
| `dlp-server`   | Go yönetim sunucusu (mTLS + JWT API, web panel)    | `app`                |
| PostgreSQL     | Birincil veritabanı (ajanlar, politikalar, alarm)  | `app`                |
| Redis          | Önbellek, oturum/rate-limit, kuyruk                 | `app`                |
| OpenSearch     | Olay arama/analiz cluster'ı (tam-metin, SIEM)      | `worker` (+`app`)    |
| Web Dashboard  | React panel (`dlp-server` tarafından sunulur)      | `app`                |
| `dlp-agent`    | İstemci ajanı (DEB ile uç noktalara dağıtılır)     | (uç noktalar)        |

**Düğüm rolleri:**

- **app**: Yönetim katmanı. `dlp-server` + PostgreSQL + Redis + web panel. Tek
  tanedir (HA dışıdır; PostgreSQL tekil birincildir).
- **worker**: OpenSearch cluster düğümü (data + cluster_manager + ingest).
- **app+worker**: Aynı makine hem yönetim hem OpenSearch düğümü. Küçük
  kurulumlarda (2-3 node) sık kullanılır.

---

## 2. Portlar

| Port  | Protokol | Bileşen      | Açıklama                                       | Erişim          |
|-------|----------|--------------|------------------------------------------------|-----------------|
| 8443  | mTLS     | dlp-server   | Ajan ↔ sunucu (X.509 istemci sertifikası)      | Uç noktalardan  |
| 9443  | HTTPS/JWT| dlp-server   | Yönetici API + web panel + enrollment          | Yöneticilerden  |
| 5432  | TCP      | PostgreSQL   | Yalnızca app düğümünde, localhost              | İç (localhost)  |
| 6379  | TCP      | Redis        | Yalnızca app düğümünde, localhost              | İç (localhost)  |
| 9200  | HTTPS    | OpenSearch   | REST API (app → cluster)                        | İç ağ (app↔ws)  |
| 9300  | TLS      | OpenSearch   | Transport (düğümler arası, node sertifikalı)   | İç ağ (ws↔ws)   |

> İç portlar (5432/6379/9200/9300) yalnızca güvenilir iç ağa/host'lara açılır.
> Yalnızca 8443 ve 9443 dış uç noktalara/yöneticilere açılmalıdır.

> Prometheus metrik toplama ayrı port açmaz: `GET /metrics` 9443 üzerinden,
> `METRICS_TOKEN` ortam değişkeniyle tanımlanan statik token ile korunarak sunulur.

---

## 3. Topoloji Seçenekleri

### 3.1 Tek Node (1 sunucu) — küçük ortam / PoC

```
            Uç noktalar (dlp-agent)
                   │  8443 mTLS / 9443 JWT
                   ▼
        ┌────────────────────────────┐
        │        NODE-1 (app)         │
        │  dlp-server  ┌───────────┐  │
        │  PostgreSQL  │ OpenSearch │ │  (tek düğüm, security off opsiyonel)
        │  Redis       └───────────┘  │
        │  Web panel                  │
        └────────────────────────────┘
```

`scripts/install-server.sh` ile kurulan klasik senaryo. Her şey localhost.
Betik yeniden çalıştırıldığında mevcut veritabanı ve sertifikaları korur; yalnızca açık
`--fresh` (+ onay / `--yes-i-know`) bunları siler.

### 3.2 İki Node — app + 1 worker

```
   Uç noktalar
       │ 8443/9443
       ▼
 ┌──────────────┐   9200/9300 TLS   ┌──────────────┐
 │ NODE-1 (app) │◄─────────────────►│ NODE-2(worker)│
 │ dlp-server   │                   │  OpenSearch   │
 │ PostgreSQL   │                   │  (data+mgr)   │
 │ Redis        │                   │               │
 │ OpenSearch?  │                   │               │
 └──────────────┘                   └──────────────┘
```

> 2 düğümlü OpenSearch cluster'da split-brain riskine karşı app düğümü de
> OpenSearch çalıştırırsa (app+worker) cluster 2 manager-uygun düğüme çıkar;
> yine de production'da tek (1) veya üç (3) manager-uygun düğüm önerilir.

### 3.3 Üç/Dört Node — app + 3 worker (önerilen production)

```
                 Uç noktalar (dlp-agent ... N adet)
                          │ 8443 mTLS / 9443 JWT
                          ▼
                 ┌──────────────────┐
                 │   NODE-1 (app)   │
                 │ dlp-server       │
                 │ PostgreSQL/Redis │
                 └────────┬─────────┘
                          │ 9200 HTTPS (REST)
         ┌────────────────┼────────────────┐
         │ 9300 TLS       │ 9300 TLS        │ 9300 TLS
         ▼                ▼                 ▼
 ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
 │ NODE-2 (ws)  │ │ NODE-3 (ws)  │ │ NODE-4 (ws)  │
 │ OpenSearch   │◄┤ OpenSearch   ├►│ OpenSearch   │
 │ data+manager │ │ data+manager │ │ data+manager │
 └──────────────┘ └──────────────┘ └──────────────┘
        └──────── OpenSearch cluster: linuxdlp ────────┘
```

- 3 OpenSearch düğümü → `cluster.initial_cluster_manager_nodes` 3 düğüm,
  quorum = 2, bir düğüm düşse de cluster ayakta kalır (HA).
- `number_of_replicas = 1` (veya düğüm sayısına göre) ile veri kaybına karşı
  koruma. (Tek node'da 0.)

---

## 4. Veri Akışı

```
[dlp-agent] --(olay, mTLS 8443)--> [dlp-server]
                                       │
                                       ├──> PostgreSQL  (kalıcı kayıt: ajan, politika, alarm, audit)
                                       ├──> Redis       (online durum, rate-limit, kısa-ömürlü)
                                       └──> OpenSearch  (olayların tam-metin arama/analiz kopyası)

[Yönetici] --(HTTPS/JWT 9443)--> [dlp-server] --(arama)--> OpenSearch cluster
                                       └──(politika push, WebSocket)--> dlp-agent
```

- PostgreSQL **kaynak doğruluk (source of truth)**; OpenSearch yalnızca arama/
  analiz içindir (kaybolursa yeniden indekslenebilir).
- OpenSearch erişilemezse `dlp-server` çalışmaya devam eder (arama devre dışı,
  olaylar PostgreSQL'e yazılmaya devam eder).

---

## 4.1 Lisans

- Lisans dosyası **yalnızca app düğümünde** durur:
  `/var/lib/dlp-server/license.lic` (`LICENSE_FILE` env ile değiştirilebilir).
  Ed25519 imzalıdır; sunucuya gömülü public key ile açılışta ve panelden
  yüklemede doğrulanır.
- Lisanssız kurulum **demo modda** çalışır (en fazla 3 ajan). Süresi dolan
  lisansta mevcut ajanlar izlenmeye devam eder, **yeni ajan kaydı (enrollment)
  reddedilir** — kayıt sınırı yalnızca app düğümünde, enrollment sırasında
  uygulanır; worker düğümlerini etkilemez.
- Lisans yükleme: panel **Ayarlar → Lisans** veya dosyayı yola kopyalayıp
  servisi yeniden başlatma.

---

## 5. Sertifika Mimarisi

İki ayrı PKI hiyerarşisi vardır:

1. **DLP CA** (`/etc/dlp-server/certs/ca.{crt,key}`)
   - Ajan mTLS istemci sertifikaları (enrollment ile dağıtılır).
   - `dlp-server` TLS sunucu sertifikası (8443/9443).
   - JWT RS256 imza anahtarları (`jwt_private.pem` / `jwt_public.pem`).

2. **OpenSearch CA** (`opensearch-ca.{crt,key}`) — cluster scripti üretir.
   - Her OpenSearch düğümü için **node sertifikası** (transport + http).
   - **admin sertifikası** (`securityadmin.sh` ile güvenlik konfigürasyonu).
   - Anahtarlar **PKCS#8** formatında olmalıdır (OpenSearch güvenlik eklentisi
     PKCS#1 `BEGIN RSA PRIVATE KEY` formatını kabul etmez — script otomatik
     `openssl pkcs8 -topk8 -nocrypt` dönüşümü yapar).
   - `dlp-server`, OpenSearch'e bu CA'yı (`OPENSEARCH_CA_CERT`) güvenerek HTTPS
     ile bağlanır.

### Sertifika İptali (CRL)

- İptal edilen ajan sertifikalarının seri numaraları `revoked_certs` tablosunda
  tutulur ve bellekte hızlı sorgu için önbelleklenir.
- **mTLS el sıkışmasında** sunulan istemci sertifikasının serisi bu listeye karşı
  kontrol edilir; iptalliyse bağlantı (8443) reddedilir — gerçek-zamanlı iptal.
- CA-imzalı X.509 CRL dosyası `/var/lib/dlp-server/crl.pem` (`CRL_PATH`) altında
  üretilir; `GET /api/v1/crl.pem` ile (SIEM/dış tüketici için) sunulur.
- Yönetim: ajan detay ekranından "Sertifikayı İptal Et" / "İptali Geri Al".

### At-Rest Şifreleme

- **DB sırları** (SMTP/LDAP/Kerberos parolaları): AES-256-GCM. Master anahtar
  `/var/lib/dlp-server/secret.key` (`SECRET_KEY_FILE`) veya `DLP_SECRET_KEY` env.
  **Kaybolursa şifreli sırlar geri alınamaz — yedekleyin.**
- **Ajan politika cache'i** (`/var/lib/dlp-agent/policy.json`): AES-256-GCM,
  anahtar ajanın mTLS özel anahtarından türetilir (ayrı anahtar yönetimi yok).

---

## 5.1 Yedekleme Kontrol Listesi (app düğümü)

Felaket kurtarma için düzenli yedeklenmesi gerekenler:

| Öğe | Konum | Kaybolursa |
|---|---|---|
| PostgreSQL dump | `pg_dump -U dlp linuxdlp` (DB adı: `DB_NAME`, varsayılan `linuxdlp`) | Tüm ajan/politika/olay/alarm kaydı gider. |
| Sır anahtarı | `/var/lib/dlp-server/secret.key` | DB'deki şifreli sırlar (SMTP/LDAP/Kerberos) geri alınamaz. |
| DLP CA | `/etc/dlp-server/certs/ca.{crt,key}` | Tüm ajanların yeniden enrollment'ı gerekir. |
| JWT anahtarları | `/etc/dlp-server/certs/jwt_*.pem` | Aktif panel oturumları düşer (yeniden üretilebilir). |
| Lisans dosyası | `/var/lib/dlp-server/license.lic` | Sunucu demo moda döner (dosya satıcıdan yeniden istenebilir). |
| Yapılandırma | `/etc/dlp-server/config.env` | DB/Redis bağlantı bilgileri elle yeniden girilir. |

> OpenSearch verisi yedek gerektirmez: PostgreSQL kaynak doğruluktur,
> indeks yeniden oluşturulabilir.

---

## 6. Ölçeklendirme Notları (500+ uç nokta)

- Ajan, sunucuya ulaşamayınca **15 dk'ya kadar üstel backoff** ile dener ve
  ağ durumu değişince (netlink) hemen yeniden bağlanır → bağlantı seli olmaz.
- Ajan olayları diske tamponlar (disk buffer), sunucu dönünce gönderir.
- `dlp-server` olay yazımını worker pool ile asenkron yapar (PostgreSQL +
  OpenSearch'e paralel).
- OpenSearch cluster yatayda büyür: worker düğümü ekleyip `seed_hosts`'a dahil
  etmek yeterlidir.
