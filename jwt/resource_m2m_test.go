package iamjwt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	iamjwt "github.com/axis-iam/vertex-sdk-go/jwt"
	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

func TestOpaqueStrictState(t *testing.T) {
	status := 200
	response := map[string]any{"active": false}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls++
		client, secret, ok := request.BasicAuth()
		if request.URL.Path != "/oauth2/introspect" || !ok || client != "resource" || secret != "fixture-only" || request.Header.Get("Cache-Control") != "no-store" {
			t.Error("invalid introspection transport")
		}
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(response)
	}))
	defer server.Close()
	provider, err := iamjwt.NewJWKSProvider(iamjwt.JWKSOptions{URL: server.URL + "/oauth2/jwks"})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := iamjwt.NewVerifier(iamjwt.VerifierOptions{JWKS: provider, Issuer: server.URL, Audience: "api://orders", AllowMachineTokens: true,
		AcceptedTokenFormats: []string{"JWT", "OPAQUE"}, Introspection: &iamjwt.IntrospectionOptions{Endpoint: server.URL + "/oauth2/introspect", ClientID: "resource", ClientSecret: "fixture-only"}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	active := map[string]any{"active": true, "iss": server.URL, "aud": []string{"api://orders"}, "sub": "client:service-a",
		"app_id": "019a9fff-1234-7000-8000-000000000001", "client_id": "service-a", "azp": "service-a", "token_use": "machine", "grant_type": "client_credentials",
		"jti": "opaque-id", "iat": now, "exp": now + 300, "scope": "orders:read", "scp": []string{"orders:read"}}
	token := "av_at_v1_" + strings.Repeat("a", 43)
	response = active
	if claims, err := verifier.Verify(context.Background(), token); err != nil || !claims.IsMachine() {
		t.Fatal("active opaque rejected")
	}
	response = map[string]any{"active": false}
	if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, iamjwt.ErrInvalidToken) {
		t.Fatal("inactive opaque accepted")
	}
	status = 503
	if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, iamjwt.ErrAuthenticationDependency) {
		t.Fatal("dependency error lost")
	}
	status = 200
	response = active
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatal("recovery did not recheck state")
	}
	response = map[string]any{"active": "true"}
	if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, iamjwt.ErrAuthenticationDependency) {
		t.Fatal("malformed state accepted")
	}
	if _, err := verifier.Verify(context.Background(), "av_at_v2_"+strings.Repeat("a", 43)); !errors.Is(err, iamjwt.ErrInvalidToken) {
		t.Fatal("unknown token representation accepted")
	}
	if calls != 5 {
		t.Fatalf("expected every request to check current state, calls=%d", calls)
	}
}

func TestResourceM2mClaims(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := jose.JSONWebKey{Key: &private.PublicKey, KeyID: "resource-test", Algorithm: "ES256", Use: "sig"}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		if request.URL.Path != "/oauth2/jwks" {
			t.Error("unexpected permission network call")
			writer.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(writer).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
	}))
	defer server.Close()
	provider, err := iamjwt.NewJWKSProvider(iamjwt.JWKSOptions{URL: server.URL + "/oauth2/jwks"})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "resource-test"))
	if err != nil {
		t.Fatal(err)
	}
	signed := func(overrides map[string]any) string {
		now := time.Now().Unix()
		claims := map[string]any{"iss": server.URL, "aud": "api://orders", "sub": "client:service-a",
			"app_id": "019a9fff-1234-7000-8000-000000000001", "client_id": "service-a", "azp": "service-a",
			"token_use": "machine", "grant_type": "client_credentials", "jti": "token-id",
			"iat": now, "exp": now + 300, "scope": "orders:read", "scp": []string{"orders:read"}}
		for name, value := range overrides {
			claims[name] = value
		}
		token, signErr := josejwt.Signed(signer).Claims(claims).Serialize()
		if signErr != nil {
			t.Fatal(signErr)
		}
		return token
	}
	verifier, err := iamjwt.NewVerifier(iamjwt.VerifierOptions{JWKS: provider, Issuer: server.URL,
		Audience: "api://orders", AllowMachineTokens: true, ClockSkewLeeway: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := verifier.Verify(context.Background(), signed(nil))
	if err != nil || !principal.IsMachine() {
		t.Fatalf("valid machine rejected: %v", err)
	}
	disabled, _ := iamjwt.NewVerifier(iamjwt.VerifierOptions{JWKS: provider, Issuer: server.URL, Audience: "api://orders"})
	if _, err = disabled.Verify(context.Background(), signed(nil)); err == nil {
		t.Fatal("machine accepted without opt-in")
	}
	vectors := []map[string]any{
		{"aud": "api://other"}, {"aud": []string{"api://orders", "api://other"}}, {"iss": "https://wrong.example"},
		{"roles": []string{}}, {"sid": nil}, {"scope": "*:*", "scp": []string{"*:*"}},
		{"scp": []string{"orders:write"}}, {"scope": "orders:read orders:read"}, {"app_id": "other"},
		{"azp": "other"}, {"token_use": "user"}, {"exp": time.Now().Unix() + 301},
		{"iat": time.Now().Unix() + 60, "exp": time.Now().Unix() + 360},
		{"iat": time.Now().Unix() - 331, "exp": time.Now().Unix() - 31},
	}
	for index, vector := range vectors {
		if _, err := verifier.Verify(context.Background(), signed(vector)); err == nil {
			t.Fatalf("vector %d accepted", index)
		}
	}
}
