package models

import (
	"testing"
	"time"
)

func chain(n int) []AuditLog {
	ts := time.Date(2026, 11, 24, 10, 0, 0, 123456000, time.UTC)
	var rows []AuditLog
	prev := AuditGenesis
	for i := 1; i <= n; i++ {
		a := AuditLog{ID: uint(i), ActorType: "admin", ActorID: "u", Action: "x", Details: "d\nsatır \"q\"", Timestamp: ts.Add(time.Duration(i) * time.Second)}
		a.PrevHash, a.Hash = prev, AuditHash(a, prev)
		prev = a.Hash
		rows = append(rows, a)
	}
	return rows
}

func TestAuditCanonicalStable(t *testing.T) {
	a := AuditLog{ID: 7, ActorType: "admin", ActorID: "u1", Action: "a", Resource: "r", Details: "d", IPAddress: "1.2.3.4",
		Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 600000000, time.FixedZone("x", 3*3600))}
	want := "\"v1\"\n\"7\"\n\"2026-01-02T00:04:05.600000Z\"\n\"admin\"\n\"u1\"\n\"a\"\n\"r\"\n\"\"\n\"d\"\n\"1.2.3.4\"\n\"genesis\""
	if got := AuditCanonical(a, AuditGenesis); got != want {
		t.Fatalf("kanonik biçim değişti:\n%s", got)
	}
	// alan sınırı kaydırma: "a","bc" ile "ab","c" aynı özeti vermemeli
	b := a
	a.Action, a.Resource = "a", "bc"
	b.Action, b.Resource = "ab", "c"
	if AuditHash(a, "p") == AuditHash(b, "p") {
		t.Fatal("alan sınırları belirsiz")
	}
}

func TestVerifyAuditChain(t *testing.T) {
	if id, _ := VerifyAuditChain(chain(5), AuditGenesis); id != 0 {
		t.Fatalf("sağlam zincir kırık raporlandı: %d", id)
	}
	// içerik değişti
	r := chain(5)
	r[2].Details = "değiştirildi"
	if id, _ := VerifyAuditChain(r, AuditGenesis); id != 3 {
		t.Fatalf("değişen kayıt id=3 beklenirdi, %d", id)
	}
	// ortadan kayıt silindi
	r = chain(5)
	r = append(r[:1], r[2:]...)
	if id, _ := VerifyAuditChain(r, AuditGenesis); id != 3 {
		t.Fatalf("silinen kayıttan sonraki id=3 beklenirdi, %d", id)
	}
	// göç öncesi hash'siz kayıtlar kabul; sonrasında hash'siz kayıt kırık
	r = append([]AuditLog{{ID: 0}}, chain(2)...)
	r[0].ID = 100 // id sırası önemsiz, yalnızca hash boşluğu
	if id, _ := VerifyAuditChain(r, AuditGenesis); id != 0 {
		t.Fatalf("göç öncesi hash'siz kayıt kabul edilmeli, %d", id)
	}
	r = chain(3)
	r[2].Hash, r[2].PrevHash = "", ""
	if id, _ := VerifyAuditChain(r, AuditGenesis); id != 3 {
		t.Fatalf("zincir ortasında hash'siz kayıt kırık olmalı, %d", id)
	}
	// anchor: baş kısaltıldıysa ilk kalan kaydın prev'i anchor olmalı
	r = chain(5)[2:]
	if id, _ := VerifyAuditChain(r, AuditGenesis); id != 3 {
		t.Fatal("anchor'sız kısaltılmış zincir kırık olmalı")
	}
	if id, _ := VerifyAuditChain(r, chain(5)[1].Hash); id != 0 {
		t.Fatalf("doğru anchor ile zincir sağlam olmalı, %d", id)
	}
}
