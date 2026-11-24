# LinuxDLP — Kurumsal Veri Sızıntısı Önleme Platformu

**Sürüm: 1.2.0** (agent + server)

LinuxDLP, Linux istemciler üzerinde çalışan hafif bir **ajan** ile bu ajanları merkezi
olarak yöneten bir **sunucu** ve **web yönetim panelinden** oluşan, uçtan uca veri
sızıntısı önleme (Data Loss Prevention) çözümüdür. Hassas verilerin (TC Kimlik No,
kredi kartı, IBAN, sağlık verisi, kurumsal gizli belgeler vb.) dosya, USB, ağ, pano,
yazıcı, e-posta ve komut kanalları üzerinden kurum dışına çıkmasını **tespit eder,
kayıt altına alır, alarm üretir ve dosya olaylarında ihlal eden dosyayı (yazıldıktan sonra) karantinaya alır.**

> **Önemli:** LinuxDLP ağırlıklı olarak bir tespit/raporlama ürünüdür. Gerçek önleme
> yalnızca şunlardadır: USB aygıt denetimi (izin listesi dışı aygıtı yetkisizleştirme /
> salt okunur yapma), USB ortamına içerikten bağımsız yazma engeli (fanotify), CUPS
> yazdırma işi iptali (best-effort) ve dosya olaylarında yazıldıktan sonra karantina.
> İçerik tabanlı "yazmadan önce engelleme" mümkün değildir.
> Kanal bazında davranış: [docs/KANAL-DAVRANIS-MATRISI.md](docs/KANAL-DAVRANIS-MATRISI.md).

> Bu doküman ürünü bütün olarak tanıtır. Bileşen bazlı ayrıntılar için:
> **[server-readme.md](server-readme.md)** (sunucu) ve **[agent-readme.md](agent-readme.md)** (ajan).

---

## 1. Kimler İçin Bu Doküman?

| Rol | Burada ne bulur? |
|-----|------------------|
| **Yazılımcı** | Mimari, repo yapısı, derleme/paketleme, API yüzeyi |
| **Sistem Yöneticisi** | DEB ile kurulum, servis yönetimi, yapılandırma, yedekleme |
| **Ağ/Network Yöneticisi** | Port ve yön (ingress/egress) matrisi, firewall kuralları |
| **Bilgi Güvenliği** | Kriptografi, kimlik doğrulama, yetkilendirme, sertleştirme, denetim |

---

## 2. Mimari

```
   ┌──────────────────────── Linux İstemciler ────────────────────────┐
   │  dlp-agent (Go, tek binary, DEB paketi, systemd ile yönetilir)    │
   │   • Dosya (inotify)   • USB (udev)     • Ağ (/proc/net + pcap)    │
   │   • Pano   • Yazıcı (CUPS)   • E-posta   • Süreç   • OCR          │
   │   • Komut yürütme (netlink)  • SNI bulut sınıflandırma            │
   │   • Karantina  • Doküman parmak izi  • Masaüstü bildirimi         │
   └───────────────┬───────────────────────────────────────┬──────────┘
                   │ mTLS (TLS 1.3, istemci sertifikası)    │ WebSocket
                   │ Olay raporu / heartbeat                │ Politika push
                   ▼  TCP 8443                               ▼  TCP 8443
   ┌──────────────────────────── LinuxDLP Sunucu ─────────────────────┐
   │  dlp-server (Go, DEB paketi, systemd)                            │
   │   Agent API (8443, mTLS)  ·  Admin API + Panel (9443, TLS+JWT)   │
   │   Worker havuzu (Redis kuyruğu)  ·  Politika motoru  ·  Notifier │
   │   Lisans doğrulama  ·  Canary rollout  ·  Retention  ·  Metrics  │
   └───┬─────────────┬──────────────┬──────────────┬─────────────────┘
       │ 5432        │ 6379         │ 9200 (ops.)   │ SMTP/Webhook/LDAP/KDC
       ▼             ▼              ▼               ▼  (opsiyonel)
   PostgreSQL      Redis        OpenSearch     E-posta / SIEM / AD / Kerberos
   (kalıcı veri)   (kuyruk/     (tam-metin     (bildirim & kimlik)
                    önbellek)    arama)

                   ▲  TCP 9443 (HTTPS)
                   │
   ┌───────────────┴───────────────┐
   │  Yönetici (Tarayıcı)          │
   │  React Web Paneli             │
   └───────────────────────────────┘
```

---

## 3. Bileşenler

| Bileşen | Teknoloji | Dağıtım | Açıklama |
|---------|-----------|---------|----------|
| **Ajan** | Go (CGO) | `dlp-agent_*.deb` | İstemcide izleme + raporlama + dosya karantinası |
| **Sunucu** | Go | `dlp-server_*.deb` | Merkezi API, politika, işleme, lisanslama |
| **Web Paneli** | React + Vite + Tailwind | sunucu içinde gömülü | Yönetim arayüzü |
| **Veritabanı** | PostgreSQL 14+ | sistem paketi | Kalıcı veri (olay, politika, kullanıcı) |
| **Önbellek/Kuyruk** | Redis 6+ | sistem paketi | Olay kuyruğu, oturum, rate-limit |
| **Arama (opsiyonel)** | OpenSearch 2+ | sistem paketi | Yüksek hacimli tam-metin arama |

---

## 4. Ana Özellikler

**Tespit kanalları:** Dosya (inotify + dinamik yeniden tarama), USB/harici disk (udev),
ağ yüklemesi (`/proc/net` + pcap), **SNI ile bulut hedef sınıflandırma** (bulut depolama,
webmail, üretken yapay zekâ, kod barındırma vb. — TLS açılmadan), pano (clipboard),
yazıcı (CUPS), e-posta, süreç, **komut yürütme denetimi** (netlink proc-connector,
gerçek zamanlı) ve görüntü/OCR.

**Hassas veri motoru:** TC Kimlik No (algoritma doğrulamalı), Vergi No, kredi kartı
(Luhn), IBAN, e-posta, pasaport, telefon ve özelleştirilebilir regex kuralları.
**Bulanık doküman parmak izi:** korunacak belgeler panele yüklenir; ajan tam eşleşmeyi
ve kısmi kopyaları (≥%60 parça kesişimi) belge sunucuya gönderilmeden tespit eder.

**Politika ve aksiyon:** Kapsam **Global / Grup / Ajan**; aksiyonlar `log` (kaydet),
`alert` (alarm), `block` (dosya olaylarında yazıldıktan sonra karantinaya al; yazdırma işini iptal eder; diğer kanallarda yalnızca raporlar — bkz. [kanal matrisi](docs/KANAL-DAVRANIS-MATRISI.md)), `notify` (kullanıcıya bildir) ve
`justify` (kullanıcıdan gerekçe iste). Ürün, hazır gelen **21 kurallı KVKK & güvenlik
politika seti** ve panel içi şablonlarla (KVKK, PCI, kaynak kodu, gizli belge) devreye girer.

**Merkezi yönetim:** İstemci gruplama, gruba toplu politika basma, toplu **yeniden
başlatma ve sürüm yükseltme**, **canary rollout** (aşamalı dağıtım; canary sağlıksızsa
otomatik durdurma), **karantina yönetimi** (panelden geri alma/silme), ajan sertifikası
**iptali (CRL)**, ajan detay ekranı, canlı sağlık göstergeleri.

**Olay ve alarm operasyonu:** Canlı olay akışı (SSE), sayfalama + olay detay paneli,
**alarm triyajı** (durum/atama/çözüm/yorum), **kullanıcı risk skoru** (UEBA-lite),
zamanlı e-posta raporları, dead-letter kuyruğu görünürlüğü ve yeniden kuyruğa alma.

**Bildirim:** Otomatik e-posta (admin tarafından düzenlenebilen şablon), webhook
(JSON), Syslog/SIEM, Splunk HEC, QRadar; ihlalde son kullanıcıya **masaüstü bildirimi**
(Wayland/X11, resmi Türkçe metinlerle).

**Kimlik & yetki:** Yerel kullanıcılar, LDAP/Active Directory (test/içe aktarma/grup
senkronu), **Kerberos/SPNEGO SSO**; rol tabanlı erişim (admin / analyst / viewer +
panelden tanımlanabilen özel roller).

**Lisanslama:** Ed25519 imzalı `.lic` lisans anahtarı; lisanssız **demo modda en fazla
3 ajan**. Süresi dolan lisansta mevcut ajanlar çalışmaya devam eder, yeni kayıt reddedilir.

**Uyumluluk & gözlemlenebilirlik:** ISO 27001 kontrolleri, KVKK; tüm yönetici/ajan
işlemleri denetim günlüğüne (audit log) yazılır; olay/alarm **saklama süreleri otomatik
uygulanır**; Prometheus `/metrics` ucu ve detaylı sağlık API'si.

---

## 5. Kurulum (DEB ile Yönetim)

Ürünün tamamı Debian/Ubuntu paketleri (`.deb`) ile dağıtılır ve `systemd` ile yönetilir.

### 5.1 Paketleri Üret

```bash
make deb            # hem dlp-agent hem dlp-server .deb üretir
# çıktı: deb/dlp-agent_<sürüm>_amd64.deb , dlp-server_<sürüm>_amd64.deb
```

### 5.2 Sunucu Kurulumu

```bash
# Önkoşullar: PostgreSQL, Redis (opsiyonel OpenSearch). install-server.sh otomatik kurar.
sudo ./scripts/install-server.sh         # bağımlılıklar + sertifikalar + ayarlar
sudo dpkg -i dlp-server_<sürüm>_amd64.deb # ya da deploy.sh ile
sudo systemctl status dlp-server
# İlk açılışta admin kullanıcı adı + şifre konsola/journald'a tek seferlik yazılır.
```

`install-server.sh` **yeniden çalıştırmaya güvenlidir**: mevcut `linuxdlp` veritabanı ve
`dlp` kullanıcısı, CA/JWT anahtarları ve `/etc/dlp-server/config.env` korunur (güncelleme
yolu veriyi silmez; `deploy-server.sh` de asla `--fresh` geçirmez). Veritabanını ve
sertifikaları **sıfırdan** kurmak için yalnızca bilerek `--fresh` kullanın: veritabanını siler,
terminalde `linuxdlp` yazarak onay ister; etkileşimsiz ortamda `--fresh --yes-i-know` gerekir.

Yönetim paneli: `https://<sunucu>:9443` — lisans anahtarı **Ayarlar → Lisans**
ekranından yüklenir (lisanssız demo mod: en fazla 3 ajan).

Çok düğümlü (2–4 node) kurulum için: [`scripts/cluster-install.sh`](scripts/cluster-install.sh)
ve [Dağıtım Topolojisi](docs/TOPOLOGY.md).

### 5.3 Ajan Kurulumu (istemcilerde)

```bash
# 1) Sunucu IP + enrollment token'ı setup.conf'a yaz
sudo cp /etc/dlp-agent/setup.conf.example /etc/dlp-agent/setup.conf
sudo nano /etc/dlp-agent/setup.conf      # SERVER_IP, ENROLLMENT_TOKEN (dosya 0600 root; token içerir)

# 2) Paketi kur — postinst otomatik enroll eder, sertifika alır, servisi başlatır
sudo dpkg -i dlp-agent_<sürüm>_amd64.deb
sudo systemctl status dlp-agent
```

### 5.4 Yaşam Döngüsü

```bash
sudo apt install ./dlp-agent_<yeni>.deb   # yükseltme (mevcut enrollment korunur)
sudo systemctl restart dlp-agent          # yeniden başlat
sudo apt remove dlp-agent                 # kaldır (sertifikalar /etc'de kalır)
sudo apt purge  dlp-agent                 # tam temizlik
```

> Ajan, sunucu panelinden de toplu/tekil olarak **yeniden başlatılabilir, durdurulabilir
> ve sürümü yükseltilebilir**. Uzaktan güncellemeler **Ed25519 imzalı** binary'lerle,
> aşamalı **canary rollout** akışıyla dağıtılabilir (komutlar WebSocket üzerinden mTLS
> ile iletilir; imza + SHA-256 + tekrar-oynatma koruması zorunludur).

---

## 6. Ağ ve Erişim Matrisi (Network)

> Tüm istemci↔sunucu trafiği TLS 1.3 ile şifrelidir. Ajan **yalnızca sunucuya** giden
> bağlantı açar; sunucudan ajana doğrudan bağlantı **yoktur** (komutlar mevcut WebSocket
> oturumu üzerinden gider). Bu, istemci tarafında açık dinleyen port gerektirmez.

| Kaynak | Hedef | Port | Protokol | Yön | Zorunlu | Açıklama |
|--------|-------|------|----------|-----|---------|----------|
| Ajan | Sunucu | **8443/tcp** | mTLS (TLS 1.3) | egress | ✅ | Kayıt, heartbeat, olay, politika stream (WS) |
| Yönetici | Sunucu | **9443/tcp** | HTTPS (TLS) | ingress | ✅ | Web paneli + Admin API |
| Sunucu | PostgreSQL | 5432/tcp | PostgreSQL | egress | ✅ | Kalıcı veri |
| Sunucu | Redis | 6379/tcp | RESP | egress | ✅ | Kuyruk/önbellek |
| Sunucu | OpenSearch | 9200/tcp | HTTPS | egress | ⛔ ops. | Tam-metin arama |
| Sunucu | SMTP | 587/465/25 | SMTP(S) | egress | ⛔ ops. | Alarm e-postası, zamanlı raporlar |
| Sunucu | LDAP/AD | 389/636 | LDAP(S) | egress | ⛔ ops. | Kimlik doğrulama |
| Sunucu | KDC (AD) | 88/tcp+udp | Kerberos | egress | ⛔ ops. | SPNEGO SSO bilet doğrulama |
| Sunucu | Webhook/SIEM | 443/514 | HTTPS/Syslog | egress | ⛔ ops. | Olay yönlendirme |
| Ajan (yerel) | 127.0.0.1 | 9090/tcp | HTTP | loopback | — | Yerel sağlık ucu (dışa kapalı) |

**Önerilen firewall politikası:**
- İstemci ağı → Sunucu: yalnızca **8443/tcp**.
- Yönetici ağı → Sunucu: yalnızca **9443/tcp** (tercihen yönetim VLAN'ı ile sınırlı).
- Sunucu egress: yalnızca yukarıdaki opsiyonel hedeflere (DB/Redis/OpenSearch genelde aynı host/segment).
- İstemcilerde ingress portu **gerekmez**.

---

## 7. Güvenlik Mimarisi (Özet)

| Alan | Uygulama |
|------|----------|
| **Taşıma** | Agent↔Sunucu mTLS + TLS 1.3; her ajana benzersiz X.509 sertifikası (internal CA); sertifika iptali (CRL) |
| **Kimlik** | JWT (RS256, 15 dk access), LDAP/AD, Kerberos/SPNEGO; bcrypt + zamanlama-saldırısı koruması |
| **Giriş gizliliği** | Login kimlik bilgileri RSA-OAEP ile uygulama katmanında şifrelenir (TLS üstüne ek katman) |
| **Yetki (RBAC)** | admin / analyst / viewer + özel roller; arama, politika, kullanıcı, ayar yönetimi yalnızca admin |
| **API sertleştirme** | Sıkı istek çözme (Content-Type zorunlu, 1 MiB gövde sınırı, fazla-veri reddi); global rate-limit (IP başına 600/dk) + yazma (60/dk) + arama (30/dk); mutlak kaynak tavanları (grup/politika/kullanıcı/rol/token); brute-force kilidi; sıkı HTTP güvenlik başlıkları + CSP |
| **Girdi doğrulama** | UUID/enum/uzunluk/format kontrolleri; kontrol karakteri ayıklama; parametreli sorgular (SQLi'ye karşı) |
| **Uzaktan komut** | Komutlarda `command_id` + `issued_at` (tekrar-oynatma koruması); güncellemede Ed25519 imza + SHA-256 zorunlu (fail-closed) |
| **Ajan dayanıklılığı** | Sunucu mesajlarına okuma tavanları (WS 16 MiB, güncelleme 256 MiB); config değer sıkıştırma — ele geçirilmiş kontrol kanalına karşı derinlemesine savunma |
| **Veri** | Hassas değerler varsayılan maskeli; olay/alarm saklama süreleri otomatik uygulanır |
| **İzlenebilirlik** | Tüm yönetici/ajan işlemleri `audit_log`; ajan tarafında tamper-evident yerel günlük + sunucuya hash zinciri çıpalama (kurcalama uzaktan tespit edilir) |

> Ayrıntılı tehdit modeli ve sertleştirme kontrolleri ilgili bileşen dokümanlarındadır.

---

## 8. Repo Yapısı

```
Linuxdlp/
├── agent/                  # Ajan (Go)
│   ├── cmd/agent/          # Giriş noktası
│   ├── internal/           # monitor/, reporter/, policy/, control/, quarantine/,
│   │                       # usernotify/, updatesig/, audit/, crypto/, enroll/...
│   ├── pkg/apitypes/       # Sunucu ile paylaşılan JSON tipleri
│   └── tools/agentsign/    # Sürüm imzalama aracı (Ed25519 keygen/sign)
├── server/                 # Sunucu (Go)
│   ├── cmd/server/         # Giriş noktası + route tanımları
│   ├── internal/           # api/, auth/, db/, cache/, notify/, kerb/, ldap/,
│   │                       # license/, revoke/, search/, worker/, ws/...
│   ├── tools/licensegen/   # Lisans üretme aracı (keygen/issue/inspect)
│   └── web/dist/           # Derlenmiş web paneli (gömülü servis edilir)
├── web/                    # React kaynak kodu (Vite + Tailwind)
├── packaging/              # DEB içerikleri (DEBIAN/, systemd unit, varsayılan config)
│   ├── agent/  └── server/
├── docs/                   # Kullanım kılavuzu + dağıtım topolojisi
├── scripts/                # install-server.sh, cluster-install.sh, deploy.sh...
├── deployments/            # setup.conf.example
└── deb/                    # Üretilen .deb paketleri
```

---

## 9. Derleme ve Dağıtım

```bash
make build-agent build-server   # binary'ler
make deb                        # .deb paketleri
make version                    # mevcut sürümleri göster
make bump                       # agent + server patch sürümünü artır
./scripts/deploy.sh             # sunucuya derle + gönder + servisi yenile
./scripts/deploy.sh --agent     # ek olarak agent .deb üret ve panele yükle
```

### Sürümleme ve değişiklik günlüğü

Sürümleme tek kaynaktan yönetilir: `agent/VERSION` ve `server/VERSION` (şu an **1.2.0**).
Paketler benzersiz sürümle damgalanır; aynı sürümün yeniden kurulumunda mevcut
enrollment korunur.

Projede izlenen yöntem:

1. **SemVer** (`MAJOR.MINOR.PATCH`) kullanılır. Ajan ve sunucu sürümleri
   **eş tutulur** — yalnızca biri değişse bile ikisi birden artırılır, böylece
   sahadaki bir kurulumun hangi bileşen çiftini çalıştırdığı tek numaradan okunur.
2. Her yeni özellik veya düzeltme devreye alınırken `make bump` ile **PATCH**
   bir artırılır. MINOR/MAJOR geçişleri (kapsamlı değişiklik, kırıcı değişiklik)
   elle belirlenir.
3. Aynı değişiklikle birlikte **[CHANGELOG.md](CHANGELOG.md)** dosyasına o sürümün
   girdisi yazılır: neyin `Eklendi` / `Değişti` / `Düzeltildi` / `Güvenlik`
   başlığına girdiği ve **neden** yapıldığı. Sürüm notu, GitHub Release metni ve
   müşteri bilgilendirmesi bu girdiden üretilir.
4. Sürüm `git tag vX.Y.Z` ile etiketlenir ve GitHub Release olarak yayımlanır.

```bash
make version                    # mevcut sürümleri göster
make bump                       # agent + server PATCH +1 (ikisi birden)
# ardından CHANGELOG.md'ye yeni sürüm başlığı eklenir
```

**İmzalama araçları (operatör):**

```bash
make agent-keygen               # sürüm imzalama anahtar çifti üret (bir kez)
make agent-sign                 # yeni agent binary'sini imzala (her sürümde)
make license-keygen             # lisans anahtar çifti üret (bir kez)
make license-issue CUSTOMER=.. EXPIRES=YYYY-AA-GG MAX_AGENTS=..   # .lic üret
```

> Özel anahtarlar repo **dışında** tutulur (`~/.dlp-release/`); asla depoya veya
> sunucuya konmaz.

---

## 10. Dokümantasyon

- **[Değişiklik Günlüğü](CHANGELOG.md)** — sürüm sürüm neyin eklendiği, değiştiği
  ve düzeltildiği.
- **[Kullanım Kılavuzu](docs/KULLANIM_KILAVUZU.md)** — kurulum, yapılandırma,
  panel kullanımı, politika yönetimi, karantina, parmak izleri, rollout, sorun giderme.
- [Dağıtım Topolojisi](docs/TOPOLOGY.md) — tek-node'dan 4-node'a ölçekleme.
- [Sunucu dokümanı](server-readme.md) — mimari, API referansı, sertleştirme.
- [Ajan dokümanı](agent-readme.md) — izleme modülleri, systemd sertleştirme, operasyon.

---

## 11. Lisans

LinuxDLP **tescilli (proprietary) yazılımdır** — açık kaynak değildir.
Kullanım, geçerli bir ticari lisans sözleşmesine ve lisans anahtarına
bağlıdır. Ayrıntılar için [LICENSE](LICENSE) ve [EULA.md](EULA.md)
dosyalarına bakın. Lisans edinmek için: yusuf.142536@gmail.com

## Release doğrulama

`make deb && make release-artifacts RELEASE_SIGN_KEY=<repo-dışı Ed25519 PEM>`
`deb/` altında `SHA256SUMS`, `SHA256SUMS.sig`, `dlp-release.pub` ve `sbom.cdx.json`
(CycloneDX) üretir. İmza anahtarı repoya girmez; üretmek için
`openssl genpkey -algorithm ED25519 -out <yol>`. Doğrulama (OpenSSL >= 3):

```
sha256sum -c SHA256SUMS
openssl pkeyutl -verify -pubin -inkey dlp-release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

`dlp-release.pub` dosyasını güvenli kanaldan (paketin yanından değil) edinip
karşılaştırın. Operasyon notları: [docs/OPERASYON.md](docs/OPERASYON.md).
