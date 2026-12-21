package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// While another connection writes, a transaction that reads before it writes must wait for its turn like a single
// statement does. SQLite doesn't wait when a read transaction is upgraded: it fails at once with "database is locked".
func TestReadFirstTransactionsWaitForOtherWriters(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tn, err := s.CreateTenant(ctx, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	u := &User{TenantID: tn.ID, Email: "a@acme.example", Name: "A", Role: RoleViewer}
	if err := s.ProvisionSSOUser(ctx, u, "saml", "a"); err != nil {
		t.Fatal(err)
	}

	for name, run := range map[string]func() error{
		"LinkSSOUser": func() error { return s.LinkSSOUser(ctx, tn.ID, u.ID, "saml", "a", RoleViewer) },
		"CreateTicketIntegration": func() error {
			return s.CreateTicketIntegration(ctx, &TicketIntegration{TenantID: tn.ID, Name: "j", Kind: "jira", Settings: "{}"})
		},
	} {
		c, err := s.DB.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- run() }()
		select {
		case err := <-done:
			t.Errorf("%s didn't wait for the other writer: %v", name, err)
			done <- nil
		case <-time.After(300 * time.Millisecond):
		}
		if _, err := c.ExecContext(ctx, `COMMIT`); err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Errorf("%s after the other writer finished: %v", name, err)
		}
	}
}
