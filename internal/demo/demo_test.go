package demo

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

func TestLabAndSeed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &Lab{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := l.Start(ctx); err != nil {
		t.Skipf("lab ports busy: %v", err)
	}
	defer l.Close()
	resp, err := http.Get("http://127.0.0.1:18081/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pw, err := Seed(ctx, st, "", false)
	if err != nil || len(pw) < 12 {
		t.Fatalf("seed: %q %v", pw, err)
	}
	u, err := st.UserByEmail(ctx, DemoEmail)
	if err != nil {
		t.Fatal(err)
	}
	mons, err := st.AllEnabledMonitors(ctx)
	if err != nil || len(mons) == 0 {
		t.Fatalf("monitors: %v %v", len(mons), err)
	}
	for _, m := range mons {
		if !m.Demo || m.TenantID != u.TenantID {
			t.Fatalf("demo monitor not labelled or in wrong tenant: %+v", m)
		}
	}
	// Seeding twice must not duplicate anything.
	if _, err := Seed(ctx, st, "", false); err != nil {
		t.Fatal(err)
	}
	again, _ := st.AllEnabledMonitors(ctx)
	if len(again) != len(mons) {
		t.Fatalf("seed not idempotent: %d then %d", len(mons), len(again))
	}
}
