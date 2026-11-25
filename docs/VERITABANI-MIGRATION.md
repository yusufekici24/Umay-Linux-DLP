# Veritabanı Şema Değişikliği ve Kod İçi Migration

Açılışta `server/internal/db/postgres.go:migrate` şunu yapar:

1. PostgreSQL advisory lock (`pg_advisory_lock`) alır — çok örnekli açılışta
   eşzamanlı DDL yarışı olmaz.
2. GORM `AutoMigrate` (yalnızca ekler: tablo/sütun/indeks; sütun silmez/tür değiştirmez).
3. `schema_version` tablosundaki kayda göre `codeMigrations` listesindeki
   uygulanmamış adımları sırayla, her biri kendi transaction'ında çalıştırır.

## Adım ekleme

`postgres.go` içindeki `codeMigrations` listesinin SONUNA ekleyin (liste boş başlar):

```go
var codeMigrations = []Migration{
    {Version: 1, Name: "agent_hostname_lowercase", Up: func(tx *gorm.DB) error {
        return tx.Exec("UPDATE agents SET hostname = lower(hostname) WHERE hostname <> lower(hostname)").Error
    }},
}
```

Kurallar:

- `Version` kesin artan ve tekil olmalıdır; uygulanmış bir adımı değiştirmeyin/silmeyin,
  yeni sürüm numarasıyla yeni adım ekleyin. (`TestCodeMigrationsValid` sırayı/tekilliği denetler.)
- `Up` idempotent yazılmalıdır (`IF NOT EXISTS`, koşullu `UPDATE`).
- Adım başarısız olursa transaction geri alınır, sürüm kaydı yazılmaz ve sunucu
  açılmaz; düzeltilince aynı adım yeniden denenir.
- Yeni sütun için önce modelde alanı ekleyin (AutoMigrate), veri dönüşümünü adımda yapın.
