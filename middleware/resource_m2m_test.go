package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/axis-iam/vertex-sdk-go/authz"
	"github.com/axis-iam/vertex-sdk-go/middleware"
)

func TestResourceM2mContextAndScope(t *testing.T) {
	base := authz.WithUser(context.Background(), &authz.User{Subject: "user-1", Permissions: []string{"*:*"}})
	source := &authz.MachinePrincipal{Subject: "client:a", ClientID: "a", Scopes: []string{"orders:read"}}
	machine := authz.WithMachine(base, source)
	source.Scopes[0] = "orders:write"
	if authz.FromContext(machine) != nil || !authz.MachineFromContext(machine).HasScope("orders:read") {
		t.Fatal("machine context retained user or mutable scope")
	}
	if authz.MachineFromContext(authz.WithUser(machine, &authz.User{Subject: "user-2"})) != nil {
		t.Fatal("user retained machine")
	}
	final := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { writer.WriteHeader(http.StatusNoContent) })
	cases := []struct {
		guard  func(http.Handler) http.Handler
		ctx    context.Context
		status int
	}{
		{middleware.RequireMachineScope("orders:read"), machine, 204},
		{middleware.RequireMachineScope("orders:write"), machine, 403},
		{middleware.RequireMachineScope("orders:read"), context.Background(), 401},
		{middleware.RequireMachineScope("orders:read"), base, 403},
		{middleware.RequireUser(), machine, 403},
		{middleware.RequirePerm(authz.PermissionKey{Resource: "orders", Action: "read"}), machine, 403},
		{middleware.RequireUser(), base, 204},
	}
	for index, fixture := range cases {
		request := httptest.NewRequest("GET", "/", nil).WithContext(fixture.ctx)
		recorder := httptest.NewRecorder()
		fixture.guard(final).ServeHTTP(recorder, request)
		if recorder.Code != fixture.status {
			t.Fatalf("case %d: %d != %d", index, recorder.Code, fixture.status)
		}
	}
}
