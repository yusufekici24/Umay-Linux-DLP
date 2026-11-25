package db

import (
	"testing"

	"gorm.io/gorm"
)

func TestCodeMigrationsValid(t *testing.T) {
	if err := validateMigrations(codeMigrations); err != nil {
		t.Fatal(err)
	}
}

func TestValidateMigrations(t *testing.T) {
	up := func(*gorm.DB) error { return nil }
	cases := []struct {
		name string
		ms   []Migration
		ok   bool
	}{
		{"bos", nil, true},
		{"sirali", []Migration{{1, "a", up}, {2, "b", up}, {5, "c", up}}, true},
		{"tekrar", []Migration{{1, "a", up}, {1, "b", up}}, false},
		{"ters", []Migration{{2, "a", up}, {1, "b", up}}, false},
		{"sifir", []Migration{{0, "a", up}}, false},
		{"upYok", []Migration{{1, "a", nil}}, false},
	}
	for _, c := range cases {
		if err := validateMigrations(c.ms); (err == nil) != c.ok {
			t.Errorf("%s: err=%v ok=%v", c.name, err, c.ok)
		}
	}
}

func TestPendingMigrations(t *testing.T) {
	up := func(*gorm.DB) error { return nil }
	ms := []Migration{{1, "a", up}, {2, "b", up}, {3, "c", up}}
	got := pendingMigrations(ms, map[int]bool{1: true, 3: true})
	if len(got) != 1 || got[0].Version != 2 {
		t.Fatalf("beklenen [2], gelen %v", got)
	}
	if len(pendingMigrations(ms, map[int]bool{1: true, 2: true, 3: true})) != 0 {
		t.Fatal("hepsi uygulanmış olmalı")
	}
}
