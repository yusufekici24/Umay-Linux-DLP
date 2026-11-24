# Operasyon Notları (sunucu)

## Dinleme adresleri
`HOST` (varsayılan `0.0.0.0`) her iki portun adresidir. Ayrı ayrı ezmek için
`AGENT_LISTEN` ve `ADMIN_LISTEN`. Örnek: panel yalnızca yönetim ağında,
ajan API'si tüm arayüzlerde:

```
ADMIN_LISTEN=10.0.0.5
AGENT_LISTEN=0.0.0.0
```

Portlar: `AGENT_PORT` (8443, mTLS), `ADMIN_PORT` (9443). 1024 altı port (örn. 443)
kullanacaksanız unit sertleştirmesi yetenekleri düşürdüğü için drop-in gerekir:

```
# systemctl edit dlp-server
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

## Güvenlik duvarı
`scripts/install-server.sh --firewall`: `ufw` kuruluysa yalnızca 8443/tcp (ajan)
ve 9443/tcp (panel) için izin kuralı ekler. Varsayılan KAPALIdır; ufw'yi
etkinleştirmez. PostgreSQL/Redis/OpenSearch portlarını dışarı açmayın.

## Veritabanı bağlantısı (TLS)
- `DB_SSLMODE` boşsa: `localhost`/`127.0.0.1`/`::1`/UNIX soketi için `disable`,
  uzak host için `verify-full`.
- Uzak host'ta `DB_SSLMODE=disable` açıkça verilirse uyarı loglanır.
- `DB_SSLROOTCERT=/etc/dlp-server/certs/db-ca.crt` verify-ca/verify-full için CA'dır.
- Şema değişiklikleri: `docs/VERITABANI-MIGRATION.md`.

## systemd sertleştirmesi
Unit yalnızca `/var/lib/dlp-server` ve `/var/log/dlp-server` yazabilir; `/etc`
ve `/opt/dlp-server/agent/dlp-agent.deb` salt okunur. Ek bir yazma yolu
(örn. sertifika üretimi) gerekiyorsa `ReadWritePaths=` ile drop-in ekleyin.
Paket kaldırılırken (`remove`/`purge`) `/var/lib/dlp-server` (secret.key dahil),
`/var/log/dlp-server` ve `/etc/dlp-server` SİLİNMEZ.
