package policy

import "sync"

// Registry hands out the policy for each tenant: the base policy (which may
// already differ per tenant, as for the demo lab), narrowed by the tenant's
// own target scope when a super admin has set one.
type Registry struct {
	Base func(tenantID int64) *Policy

	mu     sync.RWMutex
	scoped map[int64]*Policy
}

// NewRegistry creates a registry over base.
func NewRegistry(base func(tenantID int64) *Policy) *Registry {
	return &Registry{Base: base, scoped: map[int64]*Policy{}}
}

// For returns the policy for a tenant.
func (r *Registry) For(tenantID int64) *Policy {
	r.mu.RLock()
	p, ok := r.scoped[tenantID]
	r.mu.RUnlock()
	if ok {
		return p
	}
	return r.Base(tenantID)
}

// Set installs a tenant's scope; an empty list removes it.
func (r *Registry) Set(tenantID int64, cidrs []string) error {
	p, err := r.Base(tenantID).Restrict(cidrs)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(cidrs) == 0 {
		delete(r.scoped, tenantID)
		return nil
	}
	r.scoped[tenantID] = p
	return nil
}
