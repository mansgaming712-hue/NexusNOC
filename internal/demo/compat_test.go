package demo

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/auth"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestSeedUsesNocTowerDomainAndSkipsLegacyDemo(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := Seed(ctx, st, "DemoPassword123!", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UserByEmail(ctx, DemoEmail); err != nil {
		t.Fatalf("expected %s to exist: %v", DemoEmail, err)
	}

	// If a pre-rename demo@nexusnoc.local account exists, Seed must not duplicate it.
	legacySt, err := store.Open(ctx, filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer legacySt.Close()
	ten, err := legacySt.CreateTenant(ctx, "Demo Lab", "demo-lab")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword("LegacyDemoPass123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := legacySt.CreateUser(ctx, &store.User{
		TenantID: ten.ID, Email: LegacyDemoEmail, Name: "Demo Admin", PasswordHash: hash, Role: store.RoleTenantAdmin,
	}); err != nil {
		t.Fatal(err)
	}
	pw, err := Seed(ctx, legacySt, "NewPassword123!", false)
	if err != nil {
		t.Fatal(err)
	}
	if pw != "" {
		t.Fatalf("expected Seed to skip when %s exists, got password", LegacyDemoEmail)
	}
	if _, err := legacySt.UserByEmail(ctx, DemoEmail); err == nil {
		t.Fatalf("Seed created duplicate %s alongside %s", DemoEmail, LegacyDemoEmail)
	}
}
