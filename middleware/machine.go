package middleware

import (
	"net/http"

	"github.com/axis-iam/vertex-sdk-go/authz"
)

// RequireMachineScope requires a machine identity with the exact scope.
func RequireMachineScope(scope string, opts ...Option) func(http.Handler) http.Handler {
	options := applyOptions(opts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			principal := authz.MachineFromContext(request.Context())
			if principal == nil {
				status := http.StatusUnauthorized
				if authz.FromContext(request.Context()) != nil {
					status = http.StatusForbidden
				}
				options.responder(w, request, status, "MACHINE_REQUIRED", "Machine identity required")
				return
			}
			if !principal.HasScope(scope) {
				options.responder(w, request, http.StatusForbidden, "INSUFFICIENT_SCOPE", "Required scope is missing")
				return
			}
			next.ServeHTTP(w, request)
		})
	}
}

// RequireUser rejects machine identities and requires an authenticated user.
func RequireUser(opts ...Option) func(http.Handler) http.Handler {
	options := applyOptions(opts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			if authz.MachineFromContext(request.Context()) != nil {
				options.responder(w, request, http.StatusForbidden, "USER_REQUIRED", "User identity required")
				return
			}
			if authz.FromContext(request.Context()) == nil {
				options.responder(w, request, http.StatusUnauthorized, "UNAUTHORIZED", "User identity required")
				return
			}
			next.ServeHTTP(w, request)
		})
	}
}
