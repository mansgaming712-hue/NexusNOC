package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every variable the server reads is named in docs/configuration.md, the
// reference operators look things up in.
func TestEveryVariableDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`"(NOCTOWER_[A-Z0-9_]*[A-Z0-9])"`)
	for _, f := range []string{"config.go", "transport.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllSubmatch(src, -1) {
			if name := string(m[1]); !strings.Contains(string(doc), "`"+name+"`") {
				t.Errorf("%s (read in %s) is not in docs/configuration.md", name, f)
			}
		}
	}
}
