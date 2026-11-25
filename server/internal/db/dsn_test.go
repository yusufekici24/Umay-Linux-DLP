package db

import "testing"

func TestBuildDSNQuotes(t *testing.T) {
	got := buildDSN(Config{Host: "db", Port: 5432, User: "dlp", Password: `a b'c\\ sslmode=disable`, DBName: "linuxdlp", SSLMode: "verify-full", SSLRootCert: "/etc/ca dir/ca.crt"})
	want := `host='db' port=5432 user='dlp' password='a b\'c\\\\ sslmode=disable' dbname='linuxdlp' sslmode='verify-full' TimeZone=UTC sslrootcert='/etc/ca dir/ca.crt'`
	if got != want {
		t.Fatalf("\ngot  %s\nwant %s", got, want)
	}
}
