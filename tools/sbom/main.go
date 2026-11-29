// Command sbom prints a CycloneDX 1.5 JSON bill of materials for NexusNOC:
// the Go modules linked into the binary (from `go list -deps`) and the npm
// packages bundled into the web UI (from web/package-lock.json, runtime only).
// It needs nothing beyond the Go toolchain.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	Scope   string `json:"scope,omitempty"`
}

func main() {
	version := "0.1.0-dev"
	if len(os.Args) > 1 {
		version = os.Args[1]
	}
	comps, err := goModules()
	if err != nil {
		fail(err)
	}
	npm, err := npmPackages("web/package-lock.json")
	if err != nil {
		fail(err)
	}
	comps = append(comps, npm...)
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })
	serial := make([]byte, 16)
	_, _ = rand.Read(serial)
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": "urn:uuid:" + uuid(serial),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]any{"type": "application", "name": "nexusnoc", "version": version,
				"licenses": []any{map[string]any{"license": map[string]any{"id": "Apache-2.0"}}}},
		},
		"components": comps,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		fail(err)
	}
}

// goModules lists the modules of packages actually compiled into the binary.
func goModules() ([]component, error) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", "./cmd/nexusnoc").Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	seen := map[string]bool{}
	var list []component
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		list = append(list, component{Type: "library", Name: f[0], Version: f[1], PURL: "pkg:golang/" + f[0] + "@" + f[1]})
	}
	return list, sc.Err()
}

// npmPackages reads runtime (non-dev) packages from an npm v3 lockfile.
func npmPackages(path string) ([]component, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed repository path
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	var list []component
	for k, p := range lock.Packages {
		if k == "" || p.Dev {
			continue
		}
		name := k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
		purlName := name
		if strings.HasPrefix(name, "@") {
			purlName = "%40" + name[1:]
		}
		list = append(list, component{Type: "library", Name: name, Version: p.Version, PURL: "pkg:npm/" + purlName + "@" + p.Version, Scope: "required"})
	}
	return list, nil
}

func uuid(b []byte) string {
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "sbom:", err)
	os.Exit(1)
}
