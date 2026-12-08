package iamjwt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type introspectionRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip introspectionRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

type introspectionTestBody struct {
	reader   io.Reader
	closeErr error
	closeN   int
}

func (body *introspectionTestBody) Read(buffer []byte) (int, error) {
	return body.reader.Read(buffer)
}

func (body *introspectionTestBody) Close() error {
	body.closeN++
	return body.closeErr
}

type introspectionTestReadError struct{}

func (introspectionTestReadError) Read([]byte) (int, error) {
	return 0, errors.New("private read detail")
}

func TestOpaqueIntrospectionResponseLifecycle(t *testing.T) {
	valid := opaqueIntrospectionTestResponse(t)
	tests := []struct {
		name       string
		statusCode int
		body       io.Reader
		wantError  error
	}{
		{name: "success", statusCode: http.StatusOK, body: strings.NewReader(valid)},
		{name: "http status", statusCode: http.StatusServiceUnavailable, body: strings.NewReader("private status detail"), wantError: ErrAuthenticationDependency},
		{name: "read failure", statusCode: http.StatusOK, body: introspectionTestReadError{}, wantError: ErrAuthenticationDependency},
		{name: "oversized response", statusCode: http.StatusOK, body: bytes.NewReader(bytes.Repeat([]byte(" "), 65537)), wantError: ErrAuthenticationDependency},
		{name: "malformed json", statusCode: http.StatusOK, body: strings.NewReader("{"), wantError: ErrAuthenticationDependency},
		{name: "missing active", statusCode: http.StatusOK, body: strings.NewReader(`{"iss":"https://issuer.test"}`), wantError: ErrAuthenticationDependency},
		{name: "inactive", statusCode: http.StatusOK, body: strings.NewReader(`{"active":false}`), wantError: ErrInvalidToken},
		{name: "invalid claims", statusCode: http.StatusOK, body: strings.NewReader(`{"active":true}`), wantError: ErrInvalidToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := &introspectionTestBody{reader: test.body}
			verifier := opaqueIntrospectionTestVerifier(body, test.statusCode)
			claims, err := verifier.introspect(context.Background(), "opaque-token")
			if test.wantError == nil {
				if err != nil || claims == nil || !claims.IsMachine() {
					t.Fatalf("expected valid machine claims, got claims=%v err=%v", claims, err)
				}
			} else if !errors.Is(err, test.wantError) {
				t.Fatalf("expected %v, got %v", test.wantError, err)
			}
			if body.closeN != 1 {
				t.Fatalf("response body close count = %d, want 1", body.closeN)
			}
		})
	}
}

func TestOpaqueIntrospectionCloseFailure(t *testing.T) {
	privateCloseDetail := errors.New("private close detail")
	tests := []struct {
		name      string
		body      string
		wantError error
	}{
		{name: "success becomes dependency failure", body: opaqueIntrospectionTestResponse(t), wantError: ErrAuthenticationDependency},
		{name: "existing invalid token failure is preserved", body: `{"active":false}`, wantError: ErrInvalidToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := &introspectionTestBody{reader: strings.NewReader(test.body), closeErr: privateCloseDetail}
			verifier := opaqueIntrospectionTestVerifier(body, http.StatusOK)
			claims, err := verifier.introspect(context.Background(), "opaque-token")
			if !errors.Is(err, test.wantError) {
				t.Fatalf("expected %v, got %v", test.wantError, err)
			}
			if claims != nil {
				t.Fatal("claims returned when response close failed")
			}
			if strings.Contains(err.Error(), privateCloseDetail.Error()) {
				t.Fatal("response close detail leaked in verification error")
			}
			if body.closeN != 1 {
				t.Fatalf("response body close count = %d, want 1", body.closeN)
			}
		})
	}
}

func TestOpaqueIntrospectionEndpointValidation(t *testing.T) {
	base := IntrospectionOptions{ClientID: "resource", ClientSecret: "fixture-only"}
	validEndpoints := []string{
		"https://issuer.test/oauth2/introspect",
		"http://localhost:8080/oauth2/introspect",
		"http://127.0.0.1:8080/oauth2/introspect",
		"http://[::1]:8080/oauth2/introspect",
	}
	for _, endpoint := range validEndpoints {
		t.Run("accept "+endpoint, func(t *testing.T) {
			config := base
			config.Endpoint = endpoint
			if err := validateIntrospection(&config); err != nil {
				t.Fatalf("expected trusted endpoint to be accepted: %v", err)
			}
		})
	}
	invalidConfigs := []struct {
		name   string
		change func(*IntrospectionOptions)
	}{
		{name: "empty endpoint", change: func(config *IntrospectionOptions) { config.Endpoint = "" }},
		{name: "malformed endpoint", change: func(config *IntrospectionOptions) { config.Endpoint = "https://issuer.test/%zz" }},
		{name: "remote http", change: func(config *IntrospectionOptions) { config.Endpoint = "http://issuer.test/oauth2/introspect" }},
		{name: "userinfo", change: func(config *IntrospectionOptions) {
			config.Endpoint = "https://user:secret@issuer.test/oauth2/introspect"
		}},
		{name: "query", change: func(config *IntrospectionOptions) {
			config.Endpoint = "https://issuer.test/oauth2/introspect?token=leak"
		}},
		{name: "fragment", change: func(config *IntrospectionOptions) { config.Endpoint = "https://issuer.test/oauth2/introspect#fragment" }},
		{name: "blank client id", change: func(config *IntrospectionOptions) { config.ClientID = " " }},
		{name: "colon in client id", change: func(config *IntrospectionOptions) { config.ClientID = "resource:other" }},
		{name: "blank client secret", change: func(config *IntrospectionOptions) { config.ClientSecret = " " }},
	}
	for _, test := range invalidConfigs {
		t.Run("reject "+test.name, func(t *testing.T) {
			config := base
			config.Endpoint = "https://issuer.test/oauth2/introspect"
			test.change(&config)
			if err := validateIntrospection(&config); err == nil {
				t.Fatal("expected invalid introspection configuration to be rejected")
			}
		})
	}
	if err := validateIntrospection(nil); err == nil {
		t.Fatal("expected missing introspection configuration to be rejected")
	}
}

func opaqueIntrospectionTestVerifier(body *introspectionTestBody, statusCode int) *Verifier {
	return &Verifier{
		expectedIssuer:   "https://issuer.test",
		expectedAudience: "api://orders",
		allowMachines:    true,
		introspection:    &IntrospectionOptions{Endpoint: "https://issuer.test/oauth2/introspect", ClientID: "resource", ClientSecret: "fixture-only"},
		introspectionHTTP: &http.Client{Transport: introspectionRoundTripper(func(request *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: statusCode, Header: make(http.Header), Body: body, Request: request}, nil
		})},
	}
}

func opaqueIntrospectionTestResponse(t *testing.T) string {
	t.Helper()
	now := time.Now().Unix()
	response, err := json.Marshal(map[string]any{
		"active": true, "iss": "https://issuer.test", "aud": []string{"api://orders"}, "sub": "client:service-a",
		"app_id": "019a9fff-1234-7000-8000-000000000001", "client_id": "service-a", "azp": "service-a",
		"token_use": "machine", "grant_type": "client_credentials", "jti": "opaque-id", "iat": now,
		"exp": now + 300, "scope": "orders:read", "scp": []string{"orders:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(response)
}
