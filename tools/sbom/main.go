// sbom: `go version -m <binary>` ve `npm ls --all --json` çıktılarından basit
// bir CycloneDX 1.5 JSON SBOM üretir (yalnızca stdlib).
//
//	go run ./tools/sbom -name dlp-server -version 1.1.2 \
//	    -go dlp-server -go dlp-agent -npm npm-ls.json > sbom.cdx.json
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Purl    string `json:"purl"`
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// parseGoModules `go version -m` çıktısındaki "dep" satırlarını ayrıştırır.
func parseGoModules(out string) []component {
	var cs []component
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && f[0] == "dep" {
			cs = append(cs, component{Type: "library", Name: f[1], Version: f[2], Purl: "pkg:golang/" + f[1] + "@" + f[2]})
		}
	}
	return cs
}

type npmNode struct {
	Version      string             `json:"version"`
	Dependencies map[string]npmNode `json:"dependencies"`
}

// parseNpm `npm ls --all --json` ağacını düzleştirir.
func parseNpm(data []byte) ([]component, error) {
	var root npmNode
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	var cs []component
	var walk func(map[string]npmNode)
	walk = func(m map[string]npmNode) {
		for name, n := range m {
			if n.Version != "" {
				cs = append(cs, component{Type: "library", Name: name, Version: n.Version, Purl: "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + n.Version})
			}
			walk(n.Dependencies)
		}
	}
	walk(root.Dependencies)
	return cs, nil
}

func dedupe(cs []component) []component {
	seen := map[string]bool{}
	var out []component
	for _, c := range cs {
		if !seen[c.Purl] {
			seen[c.Purl] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Purl < out[j].Purl })
	return out
}

func main() {
	var gos multi
	name := flag.String("name", "linuxdlp", "ana bileşen adı")
	ver := flag.String("version", "", "ana bileşen sürümü")
	npm := flag.String("npm", "", "npm ls --all --json çıktı dosyası")
	flag.Var(&gos, "go", "Go binary (tekrarlanabilir)")
	flag.Parse()

	var cs []component
	for _, b := range gos {
		out, err := exec.Command("go", "version", "-m", b).Output()
		if err != nil {
			fmt.Fprintf(os.Stderr, "go version -m %s: %v\n", b, err)
			os.Exit(1)
		}
		cs = append(cs, parseGoModules(string(out))...)
	}
	if *npm != "" {
		data, err := os.ReadFile(*npm)
		if err == nil {
			var n []component
			if n, err = parseNpm(data); err == nil {
				cs = append(cs, n...)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "npm: %v\n", err)
			os.Exit(1)
		}
	}
	bom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata":    map[string]any{"component": component{Type: "application", Name: *name, Version: *ver}},
		"components":  dedupe(cs),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		os.Exit(1)
	}
}
