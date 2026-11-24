# Yedekleme ve Felaket Kurtarma

## Hedefler
| | Hedef | Dayanak |
|---|---|---|
| RPO | 24 saat (günlük yedek) | `dlp-backup.timer` günlük; daha sıkı RPO için PostgreSQL WAL arşivleme ayrıca kurulmalı (kapsam dışı) |
| RTO | 2 saat | temiz sunucu + `install-server.sh` + `dlp-restore.sh` |

## Ne yedeklenir
`scripts/dlp-backup.sh` tek şifreli arşiv üretir (`dlp-backup-<UTC>.tar.age|.enc` + `.sha256`, dizin 0700, dosyalar 0600):

- `db.dump`: `pg_dump -Fc` (DB adı/kullanıcı/parola `config.env`'den; parola ortamla verilir, `ps`'te görünmez)
- `conf/`: `/etc/dlp-server` (config.env, sertifikalar, JWT anahtarları, ara CA anahtarı)
- `data/`: `/var/lib/dlp-server` (`secret.key`, lisans/control dosyaları, `crl.pem`)

**Kök CA anahtarı (`certs/ca.key`) arşive KONMAZ** (`BACKUP_INCLUDE_ROOT_CA_KEY=1` ile zorlanabilir). Betik her çalışmada bunu uyarır. Kök anahtar yalnızca ara CA yenilemek için gerekir; çevrimdışı (şifreli USB/kasa) saklayın. Kaybolursa kayıtlı tüm ajanlar yeniden kaydedilmek zorunda kalır.

**Redis yedeklenmez.** Kuyruk geçicidir; olaylar PostgreSQL'e yazılır, AOF zaten açıktır (`install-server.sh`) ve kaybı yalnızca uçuştaki işi etkiler.

**OpenSearch** iki yoldan kurtarılır:
1. Varsayılan: PostgreSQL gerçek kaynaktır; olay listesi/aramaları PostgreSQL'den de yapılır, indeks arama kopyasıdır. Geri yüklemeden sonra sunucu açılışta eksik indeksi oluşturur ve yeni olaylar indekslenir. Toplu "PostgreSQL'den yeniden indeksle" aracı YOKTUR: geri yüklenen eski olaylar, indeksin kendisi geri gelmedikçe (snapshot, madde 2) indekste görünmez. Ayrıca indeksleme yeniden deneme durumu Redis'te tutulur (`dlp:events:index:retry`, yedeklenmez) ve geri yüklemede kaybolur. `scripts/opensearch-reconcile.sh` yalnızca indekste kalmış FAZLA belgeleri temizler, eksikleri eklemez.
2. Opsiyonel snapshot: OpenSearch `opensearch.yml`'ye `path.repo: ["/var/backups/opensearch"]` ekleyin (dizin `opensearch` kullanıcısına ait), servisi yeniden başlatın, depoyu kaydedin:
   `PUT _snapshot/dlp-backup {"type":"fs","settings":{"location":"/var/backups/opensearch"}}` (admin ile).
   `/etc/dlp-server/backup.conf` içine `BACKUP_OPENSEARCH_SNAPSHOT=1` yazın. Snapshot yetkisi `dlp_server` kullanıcısında YOKTUR; betik `admin` kullanıcısını ve `/etc/dlp-server/opensearch-admin.pass` dosyasını kullanır (`BACKUP_OPENSEARCH_USERNAME`, `BACKUP_OPENSEARCH_PASSWORD_FILE` ile değiştirilebilir). Snapshot dizinini ayrıca yedek diskine kopyalayın.

## Kurulum / etkinleştirme (opt-in)
Paket zamanlayıcıyı etkinleştirmez. Kurulumla birlikte: `sudo scripts/install-server.sh --backup` (betikleri `/usr/local/sbin`'e, unit'leri `/lib/systemd/system`'e koyar, `/var/backups/dlp` 0700 oluşturur, `dlp-backup.timer`'ı etkinleştirir). Elle:

```
sudo install -m 750 scripts/dlp-backup.sh scripts/dlp-restore.sh /usr/local/sbin/
sudo install -m 644 packaging/server/lib/systemd/system/dlp-backup.{service,timer} /lib/systemd/system/
sudo install -d -m 700 /var/backups/dlp
sudo systemctl daemon-reload && sudo systemctl enable --now dlp-backup.timer
```

Şifreleme anahtarı (biri ZORUNLU; yoksa yedek alınmaz, düz metin yedek yazılmaz):
- **age (önerilen, kimlik doğrulamalı):** `age-keygen -o dlp-backup.key` başka bir makinede; yalnızca public key'i (`age1...`) `/etc/dlp-server/backup.conf`'a `BACKUP_AGE_RECIPIENT=age1...` olarak yazın. Özel anahtar sunucuda durmaz.
- **openssl (age yoksa):** `(umask 077; openssl rand -base64 48 > /etc/dlp-server/backup.pass)`. Algoritma `aes-256-cbc -pbkdf2 -iter 600000` (`openssl enc` AEAD/GCM desteklemez). CBC kimlik doğrulaması yapmaz; bütünlük için SHA-256 dosyası kullanılır, ancak saldırgan arşiv ile `.sha256`'yı birlikte değiştirebilir: SHA-256 değerlerini yedek alanın dışında da tutun ya da age kullanın. Parola dosyası arşive girmez; parolayı ÇEVRİMDIŞI ayrıca saklayın, sunucu kaybında yedek açılamaz.

Diğer ayarlar (`backup.conf`, KEY=VALUE): `BACKUP_DIR` (varsayılan `/var/backups/dlp`; farklı dizin için unit'te `ReadWritePaths=` drop-in gerekir), `BACKUP_RETENTION_DAYS` (14). Eskiler yalnızca yeni yedek başarıyla yazılırsa silinir. Hata durumunda betik sıfır olmayan kodla çıkar, unit `failed` olur: `journalctl -u dlp-backup`. Yedekleri ayrıca başka bir makineye/ortama kopyalayın (aynı diskteki yedek disk arızasına karşı koruma değildir).

## Anahtar yönetimi
| Anahtar | Nerede | Not |
|---|---|---|
| age özel anahtarı / yedek parolası | ÇEVRİMDIŞI (kasa, ikinci kişi) | sunucuda ve yedek ortamında yan yana durmasın |
| Kök CA anahtarı `certs/ca.key` | ÇEVRİMDIŞI | arşivde yok; ara CA 2 yılda bir yenilenirken geçici geri konur |
| `secret.key` | arşivde | kaybolursa DB'deki SMTP/LDAP/Kerberos sırları çözülemez |
| `control_sign.key` | arşivde | kaybolursa ajanlar sabitlenmiş (TOFU) kontrol anahtarıyla eşleşmeyen yeni anahtarı reddeder: politika/komut uygulanmaz, tüm ajanlar yeniden enroll gerekir |

## Yedek doğrulama (aylık)
1. Ayrı/geçici bir VM'de `install-server.sh` ile temiz kurulum yapın (üretim sunucusunda DEĞİL).
2. En yeni yedeği + `.sha256`'yı kopyalayın; anahtarı çevrimdışı kasadan getirin.
3. `sudo dlp-restore.sh --identity dlp-backup.key /yol/dlp-backup-....tar.age` (openssl yedeği için `BACKUP_PASSPHRASE_FILE=...`).
4. Kontrol: servis ayakta, panele giriş, `SELECT count(*) FROM events;` üretimle uyumlu, ajan listesi geliyor.
5. Sonucu (tarih, yedek adı, süre) kayda geçirin; süre RTO ile karşılaştırılır. Test VM'i silin.

## Sıfırdan sunucuda kurtarma
1. Temiz Ubuntu/Debian; aynı sürüm `dlp-server` paketi/ikilisi ve `scripts/` dizini.
2. `sudo scripts/install-server.sh` (PostgreSQL/Redis/OpenSearch ve geçici config kurulur; yeni CA ÜRETİLİR, sonraki adımda eskisi ile değiştirilir). Eski kurulumda `--opensearch-secure` kullandıysanız aynı bayrağı verin.
3. Yedeği, `.sha256`'yı ve anahtarı sunucuya taşıyın.
4. `sudo dlp-restore.sh <arşiv>` ("linuxdlp" yazın ya da `--yes-i-know`): SHA-256 doğrular, çözer, servisi durdurur, mevcut dosyaları `/var/backups/dlp-pre-restore-<ts>.tar.gz`'a alır, `pg_restore --clean --if-exists --single-transaction` ile DB'yi yükler, `/etc/dlp-server` ve `/var/lib/dlp-server`'ı arşivdekilerle değiştirir (modlar korunur; `data/` `dlp-server` sahipliğine alınır), DB rolü parolasını geri yüklenen `config.env` ile eşitler, servisi başlatır.
5. Kök CA anahtarını çevrimdışı yedekten `/etc/dlp-server/certs/ca.key` (root:root 0600) olarak yalnızca gerekirse geri koyun; işiniz bitince tekrar kaldırın.
6. OpenSearch güvenli ise `config.env`'deki `OPENSEARCH_*` yeni sunucudaki OpenSearch'le uyuşmalıdır: yeni sunucuda `install-server.sh --opensearch-secure` çalıştırıp çıkan `dlp_server` parolasını kullanın ya da eski `config.env`'deki parolayla `internal_users` güncelleyin.
7. IP/hostname değiştiyse sunucu sertifikası SAN'ı yeni adresi içermelidir (sunucu sertifikası bir yıl; ara CA ile yeniden üretilir); ajanlar kök CA'ya güvendiği için yeniden kayıt gerekmez.

## OpenSearch yeniden indeksleme
Toplu yeniden indeksleme aracı yoktur (bilinen boşluk). Yukarıdaki gibi: eski olayların arama indeksi için snapshot alın; snapshot yoksa geçmiş olaylar PostgreSQL üzerinden erişilebilir kalır, indeks yeni olaylarla dolar. Fazla belge temizliği: `scripts/opensearch-reconcile.sh --dry-run`.
