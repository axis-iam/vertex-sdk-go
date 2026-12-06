package authz

import "context"

type MachinePrincipal struct {
	Subject       string
	ApplicationID string
	ClientID      string
	Scopes        []string
}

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

func WithMachine(ctx context.Context, principal *MachinePrincipal) context.Context {
	ctx = context.WithValue(ctx, userCtxKey, (*User)(nil))
	if principal == nil {
		return context.WithValue(ctx, machineContextKey{}, (*MachinePrincipal)(nil))
	}
	cloned := *principal
	cloned.Scopes = append([]string(nil), principal.Scopes...)
	return context.WithValue(ctx, machineContextKey{}, &cloned)
}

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
