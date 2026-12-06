package iamjwt

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	jwt "github.com/go-jose/go-jose/v4/jwt"
)

// Verifier validates IAM-issued JWTs.
type Verifier struct {
	jwks              *JWKSProvider
	expectedIssuer    string
	expectedAudience  string
	allowedAlgorithms []jose.SignatureAlgorithm
	leeway            time.Duration
	allowMachines     bool
}

// VerifierOptions configures a Verifier.
type VerifierOptions struct {
	JWKS               *JWKSProvider
	Issuer             string
	Audience           string // Application.resourceAudience; required, never inferred from client ID.
	SignatureAlgs      []jose.SignatureAlgorithm
	ClockSkewLeeway    time.Duration
	AllowMachineTokens bool
}

// NewVerifier constructs a Verifier. JWKS, Issuer, and Audience are required.
func NewVerifier(opts VerifierOptions) (*Verifier, error) {
	if opts.JWKS == nil {
		return nil, errors.New("iamjwt: nil JWKSProvider")
	}
	if opts.Issuer == "" {
		return nil, errors.New("iamjwt: empty Issuer")
	}
	if strings.TrimSpace(opts.Audience) == "" {
		return nil, errors.New("iamjwt: empty Audience (Application.resourceAudience is required)")
	}
	if len(opts.SignatureAlgs) == 0 {
		opts.SignatureAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}
	}
	if opts.ClockSkewLeeway <= 0 {
		opts.ClockSkewLeeway = 30 * time.Second
	}
	return &Verifier{
		jwks:              opts.JWKS,
		expectedIssuer:    opts.Issuer,
		expectedAudience:  opts.Audience,
		allowedAlgorithms: opts.SignatureAlgs,
		leeway:            opts.ClockSkewLeeway,
		allowMachines:     opts.AllowMachineTokens,
	}, nil
}

// Verify parses and validates a JWT, returning the union claims struct.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parsed, err := jwt.ParseSigned(token, v.allowedAlgorithms)
	if err != nil {
		return nil, verificationError(ErrInvalidToken, err)
	}
	if len(parsed.Headers) == 0 {
		return nil, verificationError(ErrInvalidToken, errors.New("missing JWT header"))
	}
	kid := parsed.Headers[0].KeyID
	if kid == "" {
		return nil, verificationError(ErrInvalidToken, errors.New("missing kid header"))
	}
	key, err := v.jwks.KeyByID(ctx, kid)
	if err != nil {
		return nil, err
	}

	var c Claims
	var raw map[string]any
	if err := parsed.Claims(key, &c, &raw); err != nil {
		return nil, verificationError(ErrInvalidToken, err)
	}

	expected := jwt.Expected{
		Issuer:      v.expectedIssuer,
		Time:        time.Now(),
		AnyAudience: jwt.Audience{v.expectedAudience},
	}
	leeway := v.leeway
	if c.IsMachine() {
		leeway = 30 * time.Second
	}
	if err := c.ValidateWithLeeway(expected, leeway); err != nil {
		return nil, verificationError(ErrInvalidToken, err)
	}
	if c.IsMachine() {
		if !v.allowMachines || parsed.Headers[0].Algorithm != string(jose.ES256) || !validMachineClaims(&c, raw, time.Now()) {
			return nil, verificationError(ErrInvalidToken, errors.New("invalid machine claims"))
		}
	}

	return &c, nil
}

var exactMachineScope = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)
var machineApplicationID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (c *Claims) IsMachine() bool {
	return c != nil && (c.TokenUse == "machine" || c.GrantType == "client_credentials" || strings.HasPrefix(c.Subject, "client:"))
}

func validMachineClaims(c *Claims, raw map[string]any, now time.Time) bool {
	if c.TokenUse != "machine" || c.GrantType != "client_credentials" || c.ClientID == "" ||
		c.Subject != "client:"+c.ClientID || c.AuthorizedParty != c.ClientID || !machineApplicationID.MatchString(c.AppID) ||
		c.ID == "" || len(c.Audience) != 1 || c.IssuedAt == nil || c.Expiry == nil ||
		c.Expiry.Time().Sub(c.IssuedAt.Time()) != 300*time.Second || c.IssuedAt.Time().After(now.Add(30*time.Second)) {
		return false
	}
	for _, name := range []string{"sid", "roles", "permissions", "org_id", "org_role", "act", "email", "workspace_id"} {
		if _, present := raw[name]; present {
			return false
		}
	}
	values := strings.Split(c.Scope, " ")
	if len(values) == 0 || len(values) != len(c.Scopes) {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if !exactMachineScope.MatchString(value) || seen[value] {
			return false
		}
		seen[value] = true
	}
	for _, value := range c.Scopes {
		if !seen[value] {
			return false
		}
		delete(seen, value)
	}
	return len(seen) == 0
}
