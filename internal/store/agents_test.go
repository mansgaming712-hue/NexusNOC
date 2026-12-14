package store

import (
	"context"
	"errors"
	"testing"
)

func TestAgentEnrolmentIsSingleUseAndExpires(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tn, _ := s.CreateTenant(ctx, "Alpha", "alpha")
	a := &Agent{TenantID: tn.ID, Name: "a", EnrollHash: "h1", EnrollExpires: Now() + 60_000}
	if err := s.CreateAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := s.EnrollAgent(ctx, "h1", "c1", "v1")
	if err != nil || got.ID != a.ID || got.EnrolledAt == 0 || got.EnrollHash != "" {
		t.Fatalf("enrol: %v %+v", err, got)
	}
	if _, err := s.EnrollAgent(ctx, "h1", "c2", "v1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("token reused: %v", err)
	}
	expired := &Agent{TenantID: tn.ID, Name: "b", EnrollHash: "h2", EnrollExpires: Now() - 1}
	_ = s.CreateAgent(ctx, expired)
	if _, err := s.EnrollAgent(ctx, "h2", "c3", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired token accepted: %v", err)
	}
	if _, err := s.AgentByCredential(ctx, "c1"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAgent(ctx, tn.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AgentByCredential(ctx, "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked credential still valid: %v", err)
	}
	// A check still pointing at the agent keeps the row from being deleted.
	m := &Monitor{TenantID: tn.ID, Name: "m", Kind: "tcp", Target: "10.0.0.1", Port: 1, IntervalS: 30, TimeoutMS: 1000, AgentID: &a.ID}
	if err := s.CreateMonitor(ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, a.ID); err == nil {
		t.Fatal("agent row deleted while a check uses it")
	}
	back, _ := s.GetMonitor(ctx, tn.ID, m.ID)
	if back.AgentID == nil || *back.AgentID != a.ID {
		t.Fatalf("agent_id not stored: %+v", back)
	}
}
