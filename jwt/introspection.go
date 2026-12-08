package iamjwt

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IntrospectionOptions configures the trusted endpoint and credentials used to verify opaque access tokens.
type IntrospectionOptions struct {
	Endpoint     string
	ClientID     string
	ClientSecret string
}

func validateIntrospection(config *IntrospectionOptions) error {
	if config == nil {
		return errors.New("iamjwt: opaque introspection configuration required")
	}
	address, err := url.Parse(config.Endpoint)
	if err != nil {
		return errors.New("iamjwt: trusted introspection endpoint and credentials required")
	}
	if address.Hostname() == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return errors.New("iamjwt: trusted introspection endpoint and credentials required")
	}
	if address.Scheme != "https" {
		localHTTP := address.Scheme == "http" && (address.Hostname() == "localhost" || address.Hostname() == "127.0.0.1" || address.Hostname() == "::1")
		if !localHTTP {
			return errors.New("iamjwt: trusted introspection endpoint and credentials required")
		}
	}
	if strings.TrimSpace(config.ClientID) == "" || strings.Contains(config.ClientID, ":") || strings.TrimSpace(config.ClientSecret) == "" {
		return errors.New("iamjwt: trusted introspection endpoint and credentials required")
	}
	return nil
}

func (v *Verifier) introspect(ctx context.Context, token string) (result *Claims, resultErr error) {
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(deadline, http.MethodPost, v.introspection.Endpoint, strings.NewReader(url.Values{"token": {token}}.Encode()))
	if err != nil {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	request.SetBasicAuth(v.introspection.ClientID, v.introspection.ClientSecret)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Cache-Control", "no-store")
	response, err := v.introspectionHTTP.Do(request)
	if err != nil {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	defer func() {
		if closeErr := response.Body.Close(); closeErr != nil && resultErr == nil {
			result = nil
			resultErr = verificationError(ErrAuthenticationDependency, nil)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(data) > 65536 {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	active, present := raw["active"].(bool)
	if !present {
		return nil, verificationError(ErrAuthenticationDependency, nil)
	}
	if !active {
		return nil, verificationError(ErrInvalidToken, nil)
	}
	var claims Claims
	if json.Unmarshal(data, &claims) != nil {
		return nil, verificationError(ErrInvalidToken, nil)
	}
	now := time.Now()
	if claims.Issuer != v.expectedIssuer || !claims.Audience.Contains(v.expectedAudience) || claims.ID == "" || claims.ClientID == "" ||
		claims.AuthorizedParty != claims.ClientID || !machineApplicationID.MatchString(claims.AppID) || claims.Subject == "" ||
		claims.IssuedAt == nil || claims.Expiry == nil || claims.IssuedAt.Time().After(now) || !claims.Expiry.Time().After(now) ||
		!claims.Expiry.Time().After(claims.IssuedAt.Time()) {
		return nil, verificationError(ErrInvalidToken, nil)
	}
	if claims.IsMachine() {
		if !v.allowMachines || !validMachineClaims(&claims, raw, now) {
			return nil, verificationError(ErrInvalidToken, nil)
		}
	} else if claims.SessionID == "" || !machineApplicationID.MatchString(claims.Subject) {
		return nil, verificationError(ErrInvalidToken, nil)
	}
	return &claims, nil
}
