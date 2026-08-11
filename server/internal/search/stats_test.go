package search

import "testing"

func TestComputeShardCapacity_BosIndeks(t *testing.T) {
	got := computeShardCapacity(IndexInfo{Exists: true, PrimaryShards: 1})
	if got.ShardCount != 1 {
		t.Fatalf("shard sayısı 1 bekleniyordu, %d geldi", got.ShardCount)
	}
	if got.FillPercent != 0 || got.Verdict != "ok" {
		t.Fatalf("boş indekste doluluk 0/ok bekleniyordu: %+v", got)
	}
}

func TestComputeShardCapacity_ShardSayisinaBolunur(t *testing.T) {
	// 3 shard, 30 GB primary, 300 belge → shard başına 10 GB / 100 belge.
	idx := IndexInfo{
		Exists:        true,
		PrimaryShards: 3,
		PrimaryBytes:  30 << 30,
		Docs:          300,
	}
	got := computeShardCapacity(idx)
	if want := int64(10 << 30); got.BytesPerShard != want {
		t.Errorf("shard başına bayt: %d bekleniyordu, %d geldi", want, got.BytesPerShard)
	}
	if got.DocsPerShard != 100 {
		t.Errorf("shard başına belge: 100 bekleniyordu, %d geldi", got.DocsPerShard)
	}
	// 10 GB / 50 GB = %20
	if got.SizePercent < 19.9 || got.SizePercent > 20.1 {
		t.Errorf("boyut doluluğu ~%%20 bekleniyordu, %%%.2f geldi", got.SizePercent)
	}
	if got.Verdict != "ok" {
		t.Errorf("verdict ok bekleniyordu, %q geldi", got.Verdict)
	}
}

func TestComputeShardCapacity_Esikler(t *testing.T) {
	cases := []struct {
		name          string
		bytesPerShard int64
		want          string
	}{
		{"yüzde 50 → ok", ShardSizeSoftLimit / 2, "ok"},
		{"yüzde 70 → watch", ShardSizeSoftLimit / 10 * 7, "watch"},
		{"yüzde 90 → critical", ShardSizeSoftLimit / 10 * 9, "critical"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := computeShardCapacity(IndexInfo{Exists: true, PrimaryShards: 1, PrimaryBytes: c.bytesPerShard, Docs: 10})
			if got.Verdict != c.want {
				t.Fatalf("verdict %q bekleniyordu, %q geldi (%%%.1f)", c.want, got.Verdict, got.FillPercent)
			}
		})
	}
}

// Belge sayısı sert sınıra dayandığında boyut düşük olsa bile kritik olmalı —
// Lucene shard başına ~2,1 milyar belgeden fazlasını kabul etmez.
func TestComputeShardCapacity_BelgeSiniriBoyuttanBaskin(t *testing.T) {
	idx := IndexInfo{
		Exists:        true,
		PrimaryShards: 1,
		PrimaryBytes:  1 << 30, // 1 GB — boyut olarak rahat
		Docs:          ShardDocLimit / 10 * 9,
	}
	got := computeShardCapacity(idx)
	if got.Verdict != "critical" {
		t.Fatalf("belge sınırına dayanan shard critical olmalıydı: %+v", got)
	}
	if got.FillPercent != got.DocsPercent {
		t.Errorf("doluluk belge yüzdesinden gelmeliydi: fill=%.2f docs=%.2f", got.FillPercent, got.DocsPercent)
	}
}

func TestComputeShardCapacity_SifirShardBolmeHatasiVermez(t *testing.T) {
	got := computeShardCapacity(IndexInfo{Exists: true, PrimaryShards: 0, PrimaryBytes: 1024, Docs: 4})
	if got.ShardCount != 1 || got.BytesPerShard != 1024 {
		t.Fatalf("shard sayısı bilinmiyorsa 1 varsayılmalıydı: %+v", got)
	}
}

func TestWatermarkOf(t *testing.T) {
	cases := []struct {
		pct  float64
		want string
	}{
		{10, "ok"},
		{84.9, "ok"},
		{85, "low"},
		{89.9, "low"},
		{90, "high"},
		{94.9, "high"},
		{95, "flood"},
		{99.9, "flood"},
	}
	for _, c := range cases {
		if got := watermarkOf(c.pct); got != c.want {
			t.Errorf("%%%.1f → %q bekleniyordu, %q geldi", c.pct, c.want, got)
		}
	}
}
