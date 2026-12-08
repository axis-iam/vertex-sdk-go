package authz

import "context"

// MachinePrincipal holds a verified client identity and its exact granted scopes.
type MachinePrincipal struct {
	Subject       string
	ApplicationID string
	ClientID      string
	Scopes        []string
}

// HasScope checks an exact granted scope; a nil principal denies access.
func (principal *MachinePrincipal) HasScope(scope string) bool {
	if principal == nil {
		return false
	}
	for _, granted := range principal.Scopes {
		if granted == scope {
			return true
		}
	}
	return false
}

type machineContextKey struct{}

// WithMachine stores an isolated machine principal and clears the user identity.
func WithMachine(ctx context.Context, principal *MachinePrincipal) context.Context {
	ctx = context.WithValue(ctx, userCtxKey, (*User)(nil))
	if principal == nil {
		return context.WithValue(ctx, machineContextKey{}, (*MachinePrincipal)(nil))
	}
	cloned := *principal
	cloned.Scopes = append([]string(nil), principal.Scopes...)
	return context.WithValue(ctx, machineContextKey{}, &cloned)
}

// MachineFromContext returns an isolated machine principal without network I/O.
func MachineFromContext(ctx context.Context) *MachinePrincipal {
	if ctx == nil {
		return nil
	}
	principal, ok := ctx.Value(machineContextKey{}).(*MachinePrincipal)
	if !ok || principal == nil {
		return nil
	}
	cloned := *principal
	cloned.Scopes = append([]string(nil), principal.Scopes...)
	return &cloned
}
