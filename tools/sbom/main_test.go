package main

import "testing"

func TestParseGoModules(t *testing.T) {
	out := "x\tgo1.26\n\tpath\tgithub.com/a/b\n\tdep\tgithub.com/x/y\tv1.2.3\th1:abc=\n\tdep\tgolang.org/x/z\tv0.1.0\n"
	cs := parseGoModules(out)
	if len(cs) != 2 || cs[0].Purl != "pkg:golang/github.com/x/y@v1.2.3" {
		t.Fatalf("%+v", cs)
	}
}

func TestParseNpm(t *testing.T) {
	cs, err := parseNpm([]byte(`{"dependencies":{"react":{"version":"19.0.0","dependencies":{"@x/y":{"version":"1.0.0"}}}}}`))
	if err != nil || len(dedupe(cs)) != 2 {
		t.Fatalf("%v %+v", err, cs)
	}
}
