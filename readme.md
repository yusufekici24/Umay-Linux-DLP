# LinuxDLP — Kurumsal Veri Sızıntısı Önleme Platformu

LinuxDLP, Linux istemciler üzerinde çalışan hafif bir **ajan** ile bu ajanları merkezi
olarak yöneten bir **sunucu** ve **web yönetim panelinden** oluşan, uçtan uca veri
sızıntısı önleme (Data Loss Prevention) çözümüdür. Hassas verilerin (TC Kimlik No,
kredi kartı, IBAN, sağlık verisi, kurumsal gizli belgeler vb.) dosya, USB, ağ, pano,
yazıcı ve e-posta kanalları üzerinden kurum dışına çıkmasını **tespit eder, kayıt altına
alır, alarm üretir ve gerektiğinde engeller.**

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
   └───────────────┬───────────────────────────────────────┬──────────┘
                   │ mTLS (TLS 1.3, istemci sertifikası)    │ WebSocket
                   │ Olay raporu / heartbeat                │ Politika push
                   ▼  TCP 8443                               ▼  TCP 8443
   ┌──────────────────────────── LinuxDLP Sunucu ─────────────────────┐
   │  dlp-server (Go, DEB paketi, systemd)                            │
   │   Agent API (8443, mTLS)  ·  Admin API + Panel (9443, TLS+JWT)   │
   │   Worker havuzu (Redis kuyruğu)  ·  Politika motoru  ·  Notifier │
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
| **Ajan** | Go (CGO) | `dlp-agent_*.deb` | İstemcide izleme + engelleme |
| **Sunucu** | Go | `dlp-server_*.deb` | Merkezi API, politika, işleme |
| **Web Paneli** | React + Vite + Tailwind | sunucu içinde gömülü | Yönetim arayüzü |
| **Veritabanı** | PostgreSQL 14+ | sistem paketi | Kalıcı veri (olay, politika, kullanıcı) |
| **Önbellek/Kuyruk** | Redis 6+ | sistem paketi | Olay kuyruğu, oturum, rate-limit |
| **Arama (opsiyonel)** | OpenSearch 2+ | sistem paketi | Yüksek hacimli tam-metin arama |

---

## 4. Ana Özellikler

**Tespit kanalları:** Dosya (inotify), USB/harici disk (udev), ağ yüklemesi
(`/proc/net` + pcap), pano (clipboard), yazıcı (CUPS), e-posta, süreç ve görüntü/OCR.

**Hassas veri motoru:** TC Kimlik No (algoritma doğrulamalı), Vergi No, kredi kartı
(Luhn), IBAN, e-posta, pasaport, telefon ve özelleştirilebilir regex kuralları.

**Politika ve aksiyon:** Kapsam **Global / Grup / Ajan**; aksiyonlar `log` (kaydet),
`alert` (alarm), `block` (karantinaya al/engelle), `notify` (kullanıcıya bildir).
Ürün, ekiplerin sıfırdan kural yazmasına gerek kalmadan hazır gelen **kapsamlı bir KVKK
& güvenlik politika seti** ile devreye girer.

**Merkezi yönetim:** İstemci gruplama, gruba toplu politika basma, gruba/ajana toplu
**yeniden başlatma ve sürüm yükseltme**, ajan detay ekranı, canlı sağlık göstergeleri.

**Bildirim:** Otomatik e-posta (admin tarafından düzenlenebilen şablon), webhook
(JSON), Syslog/SIEM, Splunk HEC, QRadar.

**Kimlik & yetki:** Yerel kullanıcılar, LDAP/Active Directory, **Kerberos/SPNEGO SSO**;
rol tabanlı erişim (admin / analyst / viewer).

**Uyumluluk:** ISO 27001 kontrolleri, KVKK; tüm yönetici/ajan işlemleri denetim
günlüğüne (audit log) yazılır.

---

## 5. Kurulum (DEB ile Yönetim)

Ürünün tamamı Debian/Ubuntu paketleri (`.deb`) ile dağıtılır ve `systemd` ile yönetilir.

### 5.1 Paketleri Üret

```bash
make deb            # hem dlp-agent hem dlp-server .deb üretir
# çıktı: deb/dlp-agent_<sürüm>_amd64.deb , deb/dlp-server_<sürüm>_amd64.deb
```

### 5.2 Sunucu Kurulumu

```bash
# Önkoşullar: PostgreSQL, Redis (opsiyonel OpenSearch). install-server.sh otomatik kurar.
sudo ./scripts/install-server.sh         # bağımlılıklar + sertifikalar + ayarlar
sudo dpkg -i dlp-server_<sürüm>_amd64.deb # ya da deploy.sh ile
sudo systemctl status dlp-server
# İlk açılışta admin kullanıcı adı + şifre konsola/journald'a tek seferlik yazılır.
```

Yönetim paneli: `https://<sunucu>:9443`

### 5.3 Ajan Kurulumu (istemcilerde)

```bash
# 1) Sunucu IP + enrollment token'ı setup.conf'a yaz
sudo cp /etc/dlp-agent/setup.conf.example /etc/dlp-agent/setup.conf
sudo nano /etc/dlp-agent/setup.conf      # SERVER_IP, ENROLLMENT_TOKEN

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
> ve sürümü yükseltilebilir** (komutlar WebSocket üzerinden mTLS ile iletilir).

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
| Sunucu | SMTP | 587/465/25 | SMTP(S) | egress | ⛔ ops. | Alarm e-postası |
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
| **Taşıma** | Agent↔Sunucu mTLS + TLS 1.3; her ajana benzersiz X.509 sertifikası (internal CA) |
| **Kimlik** | JWT (RS256, 15 dk access), LDAP/AD, Kerberos/SPNEGO; bcrypt + zamanlama-saldırısı koruması |
| **Giriş gizliliği** | Login kimlik bilgileri RSA-OAEP ile uygulama katmanında şifrelenir (TLS üstüne ek katman) |
| **Yetki (RBAC)** | admin / analyst / viewer; arama, politika, kullanıcı, ayar yönetimi yalnızca admin |
| **Sertleştirme** | Brute-force kilidi, rate-limit, sıkı HTTP güvenlik başlıkları + CSP, gövde boyutu sınırı |
| **Girdi doğrulama** | UUID/enum/uzunluk/format kontrolleri; parametreli sorgular (SQLi'ye karşı) |
| **Veri** | Hassas değerler varsayılan maskeli; istemci sertleştirmesi (CIS) için bkz. agent-readme |
| **İzlenebilirlik** | Tüm yönetici/ajan işlemleri `audit_log`; ajan tarafında tamper-evident yerel günlük |

> Ayrıntılı tehdit modeli ve sertleştirme kontrolleri ilgili bileşen dokümanlarındadır.

---

## 8. Repo Yapısı

```
Linuxdlp/
├── agent/                  # Ajan (Go) — izleme modülleri, reporter, policy engine, control
│   ├── cmd/agent/          # Giriş noktası
│   ├── internal/           # monitor/, reporter/, policy/, control/, crypto/, enroll/...
│   └── pkg/apitypes/       # Sunucu ile paylaşılan JSON tipleri
├── server/                 # Sunucu (Go)
│   ├── cmd/server/         # Giriş noktası + route tanımları
│   ├── internal/           # api/, auth/, db/, cache/, notify/, kerb/, ws/, worker/...
│   └── web/dist/           # Derlenmiş web paneli (gömülü servis edilir)
├── web/                    # React kaynak kodu (Vite)
├── packaging/              # DEB içerikleri (DEBIAN/, systemd unit, varsayılan config)
│   ├── agent/  └── server/
├── scripts/                # install-server.sh, deploy.sh
└── deb/                    # Üretilen .deb paketleri
```

---

## 9. Derleme ve Dağıtım

```bash
make build-agent build-server   # binary'ler
make deb                        # .deb paketleri
./scripts/deploy.sh             # sunucuya derle + gönder + servisi yenile
./scripts/deploy.sh --agent     # ek olarak agent .deb üret ve panele yükle
```

Sürümleme tek kaynaktan yönetilir: `agent/VERSION` ve `server/VERSION`. Paketler
benzersiz sürümle damgalanır; aynı sürümün yeniden kurulumunda mevcut enrollment korunur.

---

## 10. Lisans ve Uyumluluk

Kurum içi kullanım içindir. ISO 27001 ve KVKK kontrolleri göz önünde bulundurularak
tasarlanmıştır; üretim dağıtımından önce kurumsal bilgi güvenliği ekibinin onayı önerilir.
