# Kanal Davranış Matrisi

Bu tablo `agent/internal/monitor/*.go` ve `enforce.go` koduna göre yazılmıştır
(Faz 1, bulgu K11). LinuxDLP bir **tespit + raporlama** ürünüdür; gerçek
zamanlı **önleyici** engelleme (işlemi geri çevirme) YAPMAZ.

Tek zorlayıcı mekanizma `enforce.go:enforceBlock`: kural eylemi `block` ise ve
olay dosya tabanlıysa (`file_transfer`, `file_access`, `usb_transfer`), dosya
**yazıldıktan sonra** `/var/lib/dlp-agent/quarantine/` altına taşınır
(`quarantine.Quarantine`). `file.go` dışında hiçbir izleyici `enforceBlock`
çağırmaz.

| Kanal | İzleyici (kaynak) | `block` eyleminde ne olur | Sınıf |
|---|---|---|---|
| Dosya (yerel disk, izlenen dizinler) | `file.go` (inotify: `IN_CLOSE_WRITE`, move) | Dosya **yazıldıktan sonra** karantinaya alınır; yazma/kopya tamamlanmıştır, bu süre içinde başka süreç dosyayı okumuş/kopyalamış olabilir. Karantina başarısız olursa (`block_result=failed`) dosya yerinde kalır. | Karantinaya alır (yazıldıktan sonra) |
| USB / çıkarılabilir ortam | `usb.go` (udev `add/remove`), `file.go` (`/media`, `/run/media` izlenen dizin) | Cihaz takılması yalnızca raporlanır (cihaz engellenmez/ejekt edilmez; `alert` olursa şiddet kritik). Ortama yazılan dosyalar yukarıdaki dosya kanalı gibi karantinaya alınır (yalnızca izlenen dizin yapılandırmasında yer alıyorsa). | Cihaz: yalnızca raporlar. Dosya: karantinaya alır (yazıldıktan sonra) |
| Ağ (IP/port) | `network.go` (`/proc/net/tcp` yoklaması) | Bağlantı kesilmez; olay şiddeti `critical` olur. | Yalnızca raporlar |
| Ağ (TLS SNI) | `sni.go` (AF_PACKET, pasif) | TLS içeriği açılmaz, trafik engellenmez; yalnızca hedef alan adı/kategori olaya eklenir. | Yalnızca raporlar |
| Yazıcı / CUPS | `cups.go`, `ocr.go` | Yazdırma işi iptal edilmez; iş meta verisi/spool taranır, olay `critical` olur. | Yalnızca raporlar |
| Pano | `clipboard.go` (xclip/wl-paste yoklaması) | Pano temizlenmez/engellenmez; olay `critical` olur. | Yalnızca raporlar |
| Süreç (riskli uygulama, ekran görüntüsü) | `process.go` (/proc yoklaması) | Süreç sonlandırılmaz; olay raporlanır. | Yalnızca raporlar |
| Komut denetimi | `cmdaudit.go` (netlink proc connector) | Komut çalışmasına müdahale edilmez; yalnızca log olayı (özellik bayrağıyla açılır, politika eylemi değerlendirmez). | Yalnızca raporlar |
| E-posta | `email.go` (posta dizinleri, Thunderbird, SMTP süreçleri) | E-posta engellenmez/geri çağrılmaz; olay raporlanır. | Yalnızca raporlar |
| OCR (görüntü/PDF içeriği) | `ocr.go` | Çıkarılan metin politikaya girer; yalnızca olay üretir, dosya karantinaya alınmaz (karantina yalnızca `file.go` yolundan). | Yalnızca raporlar |

## Diğer eylemler

| Eylem | Davranış |
|---|---|
| `log` | Yalnızca kayıt. |
| `alert` | Kayıt + panelde alarm. |
| `notify` | Kayıt + masaüstü bildirimi. |
| `block` | Yukarıdaki tabloya göre: yalnızca dosya olaylarında karantina; diğerlerinde `alert` benzeri kritik kayıt. Masaüstü bildirimi "engellendi" der (`notify.go`), bu dosya dışı kanallarda gerçeği yansıtmaz. |
| `justify` | Kullanıcıdan gerekçe istenir; işlem beklemez. |

## Bilinen sınırlar

- Karantina kullanıcı alanında ve olay sonrasıdır: dosya yazıldıktan ve (varsa)
  kapatıldıktan sonra taşınır; yarış penceresi vardır.
- Yoklama tabanlı izleyiciler (ağ, süreç, pano) kısa ömürlü olayları kaçırabilir.
- Gerçek önleme (fanotify permission event, netfilter/nft, CUPS iş iptali vb.)
  yol haritasındadır, mevcut sürümde yoktur.
- `notify.go` içindeki "Erişim engellendi" bildirim metni dosya dışı kanallarda
  yanıltıcıdır; ajan kodu bu iş paketinin dışında olduğu için değiştirilmedi.
