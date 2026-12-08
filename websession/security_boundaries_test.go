package websession

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebSessionSecurityBoundaries(t *testing.T) {
	t.Run("Cookie origin and deletion", testSessionCookieBoundaries)
	t.Run("Hosted and callback redirects", testSessionRedirectBoundaries)
	t.Run("Provider secrets and browser projection", testSessionProviderBoundaries)
	t.Run("Issuer pinning and redirect rejection", testSessionIssuerBoundaries)
}

func testSessionCookieBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, origin string
		allowHTTP    bool
		secure       bool
		cookieName   string
	}{
		{"HTTPS", "https://app.example.test", false, true, "__Host-axis-session"},
		{"HTTPS with development opt in", "https://app.example.test", true, true, "__Host-axis-session"},
		{"IPv4 development", "http://127.0.0.1:8080", true, false, "axis-session-dev"},
		{"IPv6 development", "http://[::1]:8080", true, false, "axis-session-dev"},
		{"localhost development", "http://localhost:8080", true, false, "axis-session-dev"},
	} {
		t.Run(test.name, func(t *testing.T) {
			binding, err := NewCookieBinding(CookieOptions{Origin: test.origin, AllowLoopbackHTTP: test.allowHTTP})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest("GET", "http://attacker.test/", nil)
			request.Header.Set("X-Forwarded-Proto", "http")
			request.Header.Set("X-Forwarded-Host", "attacker.test")
			id, expiry := random(), time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			writer := httptest.NewRecorder()
			if err := binding.Write(context.Background(), writer, request, id, expiry); err != nil {
				t.Fatal(err)
			}
			cancelled, cancel := context.WithCancel(context.Background())
			cancel()
			if err := binding.Clear(cancelled, writer, request); err != nil {
				t.Fatal(err)
			}
			cookies := writer.Result().Cookies()
			if len(cookies) != 2 {
				t.Fatal("write and clear must each emit one Cookie")
			}
			for _, cookie := range cookies {
				if cookie.Name != test.cookieName || cookie.Secure != test.secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteLaxMode {
					t.Fatal("Cookie policy differs from validated origin")
				}
			}
			if cookies[0].Value != id || !cookies[0].Expires.Equal(expiry) || cookies[1].Value != "" || cookies[1].MaxAge != -1 || !cookies[1].Expires.Before(time.Now()) {
				t.Fatal("write or deletion changed the handle lifecycle")
			}
		})
	}
	for _, opts := range []CookieOptions{
		{Origin: "http://127.0.0.1"},
		{Origin: "http://remote.example.test", AllowLoopbackHTTP: true},
		{Origin: "http://127.0.0.1.attacker.test", AllowLoopbackHTTP: true},
		{Origin: "https://user:secret@app.example.test"},
		{Origin: "https://app.example.test/path"},
		{Origin: "https://app.example.test?redirect=evil"},
		{Origin: "https://app.example.test#fragment"},
		{Origin: "http://localhost", AllowLoopbackHTTP: true, Name: "__Host-custom"},
		{Origin: "http://localhost", AllowLoopbackHTTP: true, Name: "__Secure-custom"},
		{Origin: "https://app.example.test", Name: "invalid;name"},
	} {
		if _, err := NewCookieBinding(opts); !errors.Is(err, ErrValidation) {
			t.Fatal("unsafe Cookie configuration accepted")
		}
	}
}

func testSessionRedirectBoundaries(t *testing.T) {
	fixture, _, service := newTestService(t)
	id, _, err := service.Bootstrap(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://attacker.test", "//attacker.test", "/\\attacker.test", "/%2fattacker.test", "/%5cattacker.test", "/account#fragment", "/account\r\nLocation: https://attacker.test", "/unlisted"} {
		response := hostRequest(service, "GET", "/login?"+url.Values{"returnTo": {target}}.Encode(), "", id, "")
		if response.Code != 400 || response.Header().Get("Location") != "" {
			t.Fatal("unsafe or unlisted return target navigated")
		}
	}
	response := hostRequest(service, "GET", "/login?returnTo=%2Faccount", "", id, "")
	target, err := url.Parse(response.Header().Get("Location"))
	issuer, parseErr := url.Parse(service.cfg.Issuer)
	if err != nil || parseErr != nil || response.Code != 302 || target.Scheme != issuer.Scheme || target.Host != issuer.Host || target.Path != "/oauth2/authorize" || target.Query().Get("redirect_uri") != service.cfg.CallbackURL {
		t.Fatal("Hosted did not pin the authorization destination")
	}
	query := url.Values{"code": {"security-browser-code"}, "state": {target.Query().Get("state")}}
	fixture.mu.Lock()
	fixture.codes["security-browser-code"] = target.Query().Get("nonce")
	fixture.mu.Unlock()
	query.Set("returnTo", "https://attacker.test")
	rejected := hostRequest(service, "GET", "/callback?"+query.Encode(), "", id, "")
	if rejected.Code != 400 || rejected.Header().Get("Location") != "" || fixture.tokenCount.Load() != 0 {
		t.Fatal("callback accepted a request-controlled return target")
	}
	query.Del("returnTo")
	completed := hostRequest(service, "GET", "/callback?"+query.Encode(), "", id, "")
	if completed.Code != 302 || completed.Header().Get("Location") != "/account" || fixture.tokenCount.Load() != 1 {
		t.Fatal("callback did not use the stored allowlisted return target")
	}
}

func testSessionProviderBoundaries(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	memory, err := NewMemory(MemoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = memory.Close() })
	id := random()
	record := memoryRecord(now)
	record.AccessToken, record.RefreshToken, record.ControlSecret = "security-access-secret", "security-refresh-secret", "security-control-secret"
	record.Verifier, record.Nonce = "security-verifier-secret", "security-nonce-secret"
	record.Registrations = map[string]Registration{"local": {ID: fixtureReg, ControlSecret: "security-registration-secret"}}
	if err := memory.Create(ctx, id, record); err != nil {
		t.Fatal(err)
	}
	loaded, err := memory.Load(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AccessToken != record.AccessToken || loaded.RefreshToken != record.RefreshToken || loaded.ControlSecret != record.ControlSecret || loaded.Verifier != record.Verifier || loaded.Nonce != record.Nonce || loaded.Registrations["local"].ControlSecret != record.Registrations["local"].ControlSecret {
		t.Fatal("Provider clone lost required server-only credentials")
	}
	loaded.Version++
	if err := memory.CompareAndSwap(ctx, id, 0, loaded); err != nil {
		t.Fatal(err)
	}
	loaded.AccessToken = "mutated"
	loaded.Registrations["local"] = Registration{}
	snapshot, err := memory.Load(ctx, id)
	if err != nil || snapshot.AccessToken != record.AccessToken || snapshot.Registrations["local"].ControlSecret != record.Registrations["local"].ControlSecret {
		t.Fatal("Provider retained caller-owned mutable state")
	}
	writer := httptest.NewRecorder()
	(&Service{}).writeJSON(writer, 200, view(snapshot))
	for _, secret := range []string{record.AccessToken, record.RefreshToken, record.ControlSecret, record.Verifier, record.Nonce, record.Registrations["local"].ControlSecret} {
		if strings.Contains(writer.Body.String(), secret) || strings.Contains(fmt.Sprintf("%v %#v", snapshot, snapshot), secret) {
			t.Fatal("server-only secret leaked into browser or diagnostic projection")
		}
	}
	oversized := snapshot
	oversized.Version++
	oversized.RefreshToken = strings.Repeat("s", 65537)
	if err := memory.CompareAndSwap(ctx, id, snapshot.Version, oversized); !errors.Is(err, ErrCapacity) {
		t.Fatal("CAS did not include secret bytes in capacity validation")
	}
	oversized.Version = 0
	if err := memory.Create(ctx, random(), oversized); !errors.Is(err, ErrCapacity) {
		t.Fatal("Create did not include secret bytes in capacity validation")
	}
	previous, err := memory.Invalidate(ctx, id)
	if err != nil || previous.RefreshToken != record.RefreshToken {
		t.Fatal("revocation lost the captured server credential")
	}
	if _, err := memory.Load(ctx, id); !errors.Is(err, ErrAbsent) {
		t.Fatal("invalidated Provider record remains accessible")
	}
}

func testSessionIssuerBoundaries(t *testing.T) {
	fixture, memory, _ := newTestService(t)
	var foreignCalls atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		foreignCalls.Add(1)
		writer.WriteHeader(200)
	}))
	t.Cleanup(foreign.Close)
	var redirect, foreignDiscovery atomic.Bool
	var upstreamCalls atomic.Int32
	requestPaths := make(chan string, 16)
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		upstreamCalls.Add(1)
		requestPaths <- request.RequestURI
		if redirect.Load() {
			http.Redirect(writer, request, foreign.URL, http.StatusFound)
			return
		}
		issuer, jwks := upstream.URL, upstream.URL+"/jwks"
		if foreignDiscovery.Load() {
			jwks = foreign.URL + "/jwks"
		}
		jsonReply(writer, 200, map[string]any{"issuer": issuer, "jwks_uri": jwks, "id_token_signing_alg_values_supported": []string{"RS256"}})
	}))
	t.Cleanup(upstream.Close)
	cfg := fixture.config(memory)
	cfg.Issuer = upstream.URL
	cfg.ClientID = "//attacker.test/segment?query#fragment"
	cfg.HTTPClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	foreignDiscovery.Store(true)
	if _, err := New(context.Background(), cfg); !errors.Is(err, ErrValidation) || foreignCalls.Load() != 0 {
		t.Fatal("foreign discovery JWKS accepted or contacted")
	}
	foreignDiscovery.Store(false)
	service, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	redirect.Store(true)
	for len(requestPaths) > 0 {
		<-requestPaths
	}
	if _, err := service.PublicConfig(context.Background(), "auth-methods"); !errors.Is(err, ErrUnavailable) || foreignCalls.Load() != 0 {
		t.Fatal("configured client path escaped the fixed issuer")
	}
	if path := <-requestPaths; path != "/api/v1/apps/"+url.PathEscape(cfg.ClientID)+"/auth-methods" {
		t.Fatal("dynamic client identifier was not escaped as one path segment")
	}
	before := upstreamCalls.Load()
	err = service.request(context.Background(), "POST", "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"security-refresh-secret"}}, "", nil, nil, true)
	if !errors.Is(err, ErrUnavailable) || upstreamCalls.Load() != before+1 || foreignCalls.Load() != 0 {
		t.Fatal("upstream request followed a redirect or retried")
	}
	if strings.Contains(err.Error(), "security-refresh-secret") || strings.Contains(err.Error(), cfg.ClientSecret) {
		t.Fatal("upstream failure exposes credentials")
	}
	if _, err := New(context.Background(), cfg); !errors.Is(err, ErrUnavailable) || foreignCalls.Load() != 0 {
		t.Fatal("discovery followed a redirect")
	}
	for _, issuer := range []string{"http://remote.example.test", "https://user:secret@issuer.test", "https://issuer.test?target=evil", "https://issuer.test#fragment", "https://issuer.test/path"} {
		cfg.Issuer = issuer
		if _, err := New(context.Background(), cfg); !errors.Is(err, ErrValidation) {
			t.Fatal("unsafe issuer accepted")
		}
	}
}
