package iam_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	iam "github.com/axis-iam/vertex-sdk-go"
)

func TestResourceM2mTokenTransport(t *testing.T) {
	status := 200
	extra := false
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls++
		clientID, secret, basic := request.BasicAuth()
		if !basic || clientID != "caller" || secret != "private-test" || request.URL.Path != "/oauth2/token" {
			t.Error("invalid token request authentication")
		}
		if err := request.ParseForm(); err != nil || len(request.PostForm) != 2 ||
			request.PostForm.Get("grant_type") != "client_credentials" || request.PostForm.Get("scope") != "orders:read" {
			t.Error("invalid explicit scope request")
		}
		writer.WriteHeader(status)
		value := map[string]any{"access_token": "private-token", "token_type": "Bearer", "expires_in": 300, "scope": "orders:read"}
		if extra {
			value["refresh_token"] = nil
		}
		_ = json.NewEncoder(writer).Encode(value)
	}))
	defer server.Close()
	client, err := iam.NewClientCredentialsTokenClient(server.URL, "caller", "private-test", []string{"orders:read"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := client.RequestToken(context.Background())
	if err != nil || token.AccessToken != "private-token" || calls != 1 {
		t.Fatal("valid token response rejected")
	}
	if strings.Contains(fmt.Sprintf("%#v %#v", token, client), "private-") {
		t.Fatal("debug output exposes credentials")
	}
	for _, responseStatus := range []int{401, 503} {
		status = responseStatus
		_, err = client.RequestToken(context.Background())
		var failure *iam.MachineTokenError
		if !errors.As(err, &failure) || failure.Status != responseStatus {
			t.Fatal("typed token failure mismatch")
		}
	}
	status = 200
	extra = true
	if _, err = client.RequestToken(context.Background()); err == nil {
		t.Fatal("refresh credential accepted")
	}
	if _, err = iam.NewClientCredentialsTokenClient(server.URL, "caller", "private-test", []string{"*:*"}); err == nil {
		t.Fatal("wildcard scope accepted")
	}
}
