package iam

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const machineTokenResponse = `{"access_token":"private-token","token_type":"Bearer","expires_in":300,"scope":"orders:read"}`

type machineTokenBody struct {
	io.Reader
	closeErr error
	closes   int
}

func (body *machineTokenBody) Close() error {
	body.closes++
	return body.closeErr
}

type machineTokenReadFailure struct{}

func (machineTokenReadFailure) Read([]byte) (int, error) {
	return 0, errors.New("private-read-secret")
}

func checkMachineTokenResponse(t *testing.T, status int, reader io.Reader, closeErr error, wantStatus int) {
	t.Helper()
	body := &machineTokenBody{Reader: reader, closeErr: closeErr}
	client, err := NewClientCredentialsTokenClient("https://issuer.test", "caller", "private-client-secret", []string{"orders:read"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client.http.Transport = lintRoundTripper(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodPost || request.URL.String() != "https://issuer.test/oauth2/token" {
			t.Fatal("unexpected token destination")
		}
		return &http.Response{StatusCode: status, Body: body}, nil
	})
	token, err := client.RequestToken(context.Background())
	if calls != 1 || body.closes != 1 {
		t.Fatalf("calls=%d closes=%d; want exactly one of each", calls, body.closes)
	}
	if wantStatus == 0 {
		if err != nil || token == nil || token.AccessToken != "private-token" || len(token.Scopes) != 1 || token.Scopes[0] != "orders:read" {
			t.Fatal("valid token response rejected")
		}
		return
	}
	var failure *MachineTokenError
	if token != nil || !errors.As(err, &failure) || failure.Status != wantStatus {
		t.Fatalf("expected nil token and typed status %d; got token=%v err=%v", wantStatus, token, err)
	}
	for _, secret := range []string{"private-token", "private-client-secret", "private-read-secret", "private-close-secret"} {
		if strings.Contains(fmt.Sprintf("%v %#v", err, err), secret) {
			t.Fatal("failure exposes sensitive detail")
		}
	}
}

func TestMachineTokenResponseLifecycle(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		payload    string
		wantStatus int
	}{
		{"success", 200, machineTokenResponse, 0},
		{"unauthorized", 401, "private-token", 401},
		{"upstream failure", 502, "private-token", 503},
		{"redirect rejected", 302, "private-token", 401},
		{"oversized", 200, strings.Repeat(" ", 65537), 503},
		{"malformed JSON", 200, "{", 503},
		{"wrong JSON type", 200, "[]", 503},
		{"missing token", 200, strings.ReplaceAll(machineTokenResponse, "private-token", ""), 503},
		{"wrong token type", 200, strings.ReplaceAll(machineTokenResponse, "Bearer", "Basic"), 503},
		{"zero expiry", 200, strings.ReplaceAll(machineTokenResponse, "300", "0"), 503},
		{"excess expiry", 200, strings.ReplaceAll(machineTokenResponse, "300", "301"), 503},
		{"refresh token prohibited", 200, strings.Replace(machineTokenResponse, "{", `{"refresh_token":null,`, 1), 503},
		{"ID token prohibited", 200, strings.Replace(machineTokenResponse, "{", `{"id_token":null,`, 1), 503},
		{"scope mismatch", 200, strings.ReplaceAll(machineTokenResponse, "orders:read", "orders:write"), 503},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checkMachineTokenResponse(t, test.status, strings.NewReader(test.payload), nil, test.wantStatus)
		})
	}
	t.Run("read failure", func(t *testing.T) {
		checkMachineTokenResponse(t, 200, machineTokenReadFailure{}, nil, 503)
	})
}

func TestMachineTokenCloseFailure(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		payload    string
		wantStatus int
	}{
		{"success becomes unavailable", 200, machineTokenResponse, 503},
		{"earlier unauthorized survives", 401, "private-token", 401},
		{"earlier upstream failure survives", 503, "private-token", 503},
		{"earlier parse failure survives", 200, "{", 503},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkMachineTokenResponse(t, test.status, strings.NewReader(test.payload), errors.New("private-close-secret"), test.wantStatus)
		})
	}
	t.Run("earlier read failure survives", func(t *testing.T) {
		checkMachineTokenResponse(t, 200, machineTokenReadFailure{}, errors.New("private-close-secret"), 503)
	})
}
