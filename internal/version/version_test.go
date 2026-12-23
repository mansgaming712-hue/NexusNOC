package version

import (
	"os"
	"regexp"
	"testing"
)

// Every place that states the release version outside the Go source must
// agree with Version: an image built with `docker compose up --build` (or
// `docker build .`) takes the Dockerfile's default, not this file's.
func TestVersionStatedEverywhere(t *testing.T) {
	for _, c := range []struct{ file, pattern string }{
		{"../../Dockerfile", `(?m)^ARG VERSION=(\S+)$`},
		{"../../deploy/helm/noctower/Chart.yaml", `(?m)^appVersion: "?([^"\s]+)"?$`},
		{"../../web/package.json", `(?m)^  "version": "([^"]+)",$`},
	} {
		b, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(c.pattern).FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: no version found", c.file)
			continue
		}
		if got := string(m[1]); got != Version {
			t.Errorf("%s states version %s, want %s", c.file, got, Version)
		}
	}
}
