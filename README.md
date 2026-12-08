# Axis Vertex Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/axis-iam/vertex-sdk-go.svg)](https://pkg.go.dev/github.com/axis-iam/vertex-sdk-go)

Go SDK for the [Axis Vertex](https://github.com/axis-iam/vertex) Application Identity Platform. Provides JWT
verification, role→permission resolution with local caching, and drop-in
middleware for `net/http`, `chi`, `gin`, and `echo`.

## Opaque resource access tokens

Before switching issuance, configure `SDKConfig.AcceptedTokenFormats: []string{"JWT", "OPAQUE"}`,
the trusted `Issuer`, `Audience`, and `Introspection: &iamjwt.IntrospectionOptions{Endpoint: issuer + "/oauth2/introspect",
ClientID: resourceClientID, ClientSecret: serverSecret}`. JWT is the default. The confidential WEB/M2M introspecting
Client needs explicit verification permission in the same Application; credentials stay on the resource server.
Use `AllowMachineTokens: true` only for application resource APIs accepting machine callers. All four adapters
compose the same verifier and preserve separate user/machine request contexts.

Every Opaque request confirms current IAM state with zero positive/negative cache, no retry or JWT fallback.
Invalid/inactive tokens return 401, missing scope 403, and unavailable introspection 503
(`errors.Is(err, iamjwt.ErrAuthenticationDependency)`). Deploy verification before JWT→Opaque→JWT issuance changes;
retain JWT acceptance until older JWTs expire. Returning issuance to JWT does not revoke existing Opaque tokens.
ID tokens and IAM management tokens remain JWT. Public/browser Clients never use introspection credentials.
Clean consumers use exact candidate module archives; no new tag or registry publication is implied.

## Verification errors and dependency failures

The `jwt` package exposes `ErrInvalidToken`, `ErrUnknownKey`, `ErrJWKSFetch`,
and `ErrJWKSParse` for `errors.Is`. `errors.As` can inspect `*VerificationError`
and its wrapped cause, including context cancellation, transport errors, JSON
syntax errors, and `*JWKSStatusError`.

Authentication middleware returns `401 UNAUTHORIZED` for malformed tokens,
invalid signatures or claims, and keys absent after a successful JWKS fetch.
It returns `503 AUTH_DEPENDENCY_UNAVAILABLE` when verification needs a missing
or stale key and JWKS retrieval or parsing fails. Responses contain stable,
non-sensitive messages; inspect errors internally for diagnostics.

Refreshes are coalesced within each provider. Failed-refresh cooldown requests
retain the dependency error, while a fresh cached key remains usable even when
refreshing for another key fails. A stale cached key never bypasses verification.
The same behavior applies through the chi, gin, and echo adapters.

## Permission manifest synchronization

Use an explicit structured manifest with separate issuer/Portal endpoints. Startup defaults disabled; CI validate,
deployment upsert, and development with explicit failure policy are opt-in. Commands share three attempts and
fifteen seconds. `Observer` emits only mode/outcome/status/duration. `iam-codegen upload` now accepts a structured
`--manifest`; Go AST parsing and legacy V1 upload are retired.
Disabled startup returns `PermissionManifestStartupResult{NetworkAttempted:false}`. Development `CONTINUE`
requires a redacted event handler and cannot silently swallow failure.

Run publication as an explicit CI/deployment command outside request-serving application startup:

```go
manifestClient, err := iam.NewPermissionManifestClient(iam.PermissionManifestClientConfig{
    IssuerEndpoint: mustEnv("IAM_ISSUER_ENDPOINT"),
    PortalAPIEndpoint: mustEnv("IAM_PORTAL_API_ENDPOINT"),
    ClientID: mustEnv("IAM_SYNC_CLIENT_ID"),
    ClientSecret: mustEnv("IAM_SYNC_CLIENT_SECRET"),
})
if err != nil { log.Fatal(err) }
result, err := iam.RunPermissionManifestStartup(ctx, manifestClient, iam.PermissionManifest{
    ManifestID: "orders-service", Revision: mustEnv("GIT_COMMIT"),
    Permissions: []iam.PermissionManifestDeclaration{{Resource: "posts", Action: "read", Name: "Read posts"}},
}, iam.PermissionManifestStartupOptions{
    Mode: iam.PermissionManifestDeploymentUpsert,
    IdempotencyKey: mustEnv("IAM_IDEMPOTENCY_KEY"),
})
if err != nil || !result.NetworkAttempted { log.Fatal("permission manifest deployment failed") }
```

## Application Client contract

Create one business Application for your product, then create the ApplicationClients it needs. Go server apps and `iam-codegen` use a `WEB` or `M2M` confidential ApplicationClient. `ClientID` is `ApplicationClient.clientId`, and `ClientSecret` is that confidential client's secret. Browser or native `SPA`/`NATIVE` public clients have no secret and must not be used for this server SDK or permission sync/upload.

The optional `websession` package implements interactive WEB login in explicit
`server_session` mode. It keeps tokens, client authentication and S256 PKCE on
the application backend and provides Hosted/custom routes, bounded memory and
injectable atomic host storage. Existing resource-server/Bearer behavior remains
available. See [server sessions](docs/websession.md) and the
[Go + React example](examples/bff-react/README.md). This source candidate is not
a new published tag; consume its reviewed module archives until release.

## Install

```bash
go get github.com/axis-iam/vertex-sdk-go@v0.1.1
# adapter of your choice:
go get github.com/axis-iam/vertex-sdk-go/chi@v0.1.1
go get github.com/axis-iam/vertex-sdk-go/gin@v0.1.1
go get github.com/axis-iam/vertex-sdk-go/echo@v0.1.1
```

## Quick start (chi)

```go
import (
    iam "github.com/axis-iam/vertex-sdk-go"
    "github.com/axis-iam/vertex-sdk-go/authz"
    iamchi "github.com/axis-iam/vertex-sdk-go/chi"

    "myapp/internal/perms" // generated by iam-codegen
)

sdk, err := iam.New(&iam.SDKConfig{
    Endpoint:     "https://iam.example.com",
    ClientID:     "iam_web_or_m2m_client_id",
    Audience:     "api://orders", // Application.resourceAudience
    ClientSecret: mustEnv("IAM_CLIENT_SECRET"),
})
if err != nil { log.Fatal(err) }

// Permission-manifest publication is a separate explicit CI/deployment command.
// The request-serving process does not upload permissions at startup.

r := chi.NewRouter()
r.Use(iamchi.Authenticate(sdk))

r.With(iamchi.RequirePerm(perms.PostsRead)).Get("/posts", listPosts)
r.With(iamchi.RequirePerm(perms.PostsWrite)).Post("/posts", createPost)
r.With(iamchi.RequireStepUp("urn:iam:acr:mfa")).Post("/transfer", transfer)
```

### gin

```go
r := gin.Default()
r.Use(iamgin.Authenticate(sdk))
r.GET("/posts", iamgin.RequirePerm(perms.PostsRead), listPosts)
```

### echo

```go
e := echo.New()
e.Use(iamecho.Authenticate(sdk))
e.GET("/posts", listPosts, iamecho.RequirePerm(perms.PostsRead))
```

### plain net/http

```go
import "github.com/axis-iam/vertex-sdk-go/middleware"

mux := http.NewServeMux()
mux.Handle("/posts", sdk.Authenticate()(middleware.RequirePerm(perms.PostsRead)(listPosts)))
```

## The permission model

- Wire format: `"resource:action"` (e.g. `posts:read`).
- Matching rules are identical to `sdk-java` and `sdk-js`:
  - exact: `posts:read` matches `posts:read`
  - action wildcard: `posts:*` matches `posts:read`
  - resource wildcard: `*:read` matches `posts:read`
  - full wildcard: `*:*` matches everything
  - case-sensitive; malformed entries never match

Permissions are **not** embedded in the JWT. The SDK resolves `roles → permissions`
via `POST /open/v1/permissions:resolve`, caches the result in [ristretto][r] with
[singleflight][sf] deduplication, and surfaces the result as
`authz.User.Permissions` on the request context.

[r]: https://github.com/dgraph-io/ristretto
[sf]: https://pkg.go.dev/golang.org/x/sync/singleflight

## Current user and profile

Use request-local context for audit actor fields and permission-adjacent decisions. This path does not call IAM:

```go
func handler(w http.ResponseWriter, r *http.Request) {
    user, err := iam.MustUser(r.Context())
    if err != nil {
        http.Error(w, "unauthenticated", http.StatusUnauthorized)
        return
    }
    audit.ActorUserID = user.Subject
    audit.AppID = user.AppID
    audit.SessionID = user.SessionID
}
```

When the application needs fresher display/profile data, call IAM explicitly:

```go
profile, err := sdk.GetMe(r.Context(), accessToken)
fresh, err := sdk.GetMe(r.Context(), accessToken, iam.BypassProfileCache())
security, err := sdk.GetAccountSecuritySummary(r.Context(), accessToken)
err = sdk.ChangePassword(r.Context(), accessToken, iam.PasswordChangeRequest{
    CurrentPassword: "old",
    NewPassword:     "new",
})
sessions, err := sdk.ListAccountSessions(r.Context(), accessToken)
err = sdk.RevokeOtherAccountSessions(r.Context(), accessToken)
orgs, err := sdk.ListAccountOrganizations(r.Context(), accessToken)
switched, err := sdk.SwitchAccountOrganization(r.Context(), accessToken, "org_123")
summary, err := sdk.GetAccountPermissionSummary(r.Context(), accessToken, "org_123")
check, err := sdk.CheckAccountPermission(r.Context(), accessToken, "orders:read", "org_123")
```

`SDK.GetMe` calls `GET /api/v1/auth/me/profile` with the user's bearer token and uses a short local cache. `Client.GetMe` is the uncached low-level helper. Account/security/organization helpers use the user's bearer token and do not send the SDK client secret, Basic auth, or `X-IAM-Client-Id`.

Email verification send/verify and password forgot/reset helpers are public connected-app helpers. They use the configured ApplicationClient `ClientID` and do not send the SDK client secret. Current-user permission summary/check calls use `/api/v1/auth/me/permissions*`; wildcard behavior is owned by IAM.

Organization switch returns a refresh/reauth continuation. The Go SDK does not mutate JWT `org_id` claims locally.

Public Organization invitation preview is unauthenticated; accept can be called without a bearer token and may return `LOGIN_REQUIRED` / `LOGIN_OR_REGISTER_THEN_RETRY_ACCEPT`:

```go
preview, err := sdk.PreviewOrganizationInvitation(ctx, invitationTokenFromURL)
accepted, err := sdk.AcceptOrganizationInvitation(ctx, invitationTokenFromURL, accessTokenOrEmpty)
```

Do not persist raw invitation tokens in durable state. Keep them URL/request scoped.

`UserProfile` mirrors the current `/api/v1/auth/me/profile` response; it exposes `UserID` and nullable string pointers, not `ID`, `Roles` or `Metadata`. Roles and permissions are available from `GetAccountPermissionSummary`. Profile data is not an authorization source; runtime authorization continues to use verified JWT identity and resolved permissions.

## Portal Open API M2M client

`PortalOpenAPIClient` is a server-side confidential client for trusted integrations that call iam-portal `/open/v1/**`. It must run only in backend code that can keep an M2M `ClientSecret` private. Do not bundle it into browser, native, or SPA code.

The client requests `client_credentials` machine tokens from `{Issuer}/oauth2/token` with HTTP Basic authentication and an explicit Portal Open API scope:

- `portal:openapi:read` for `GET`
- `portal:openapi:write` for `POST`, `PUT`, `PATCH`, and `DELETE`

Read and write tokens are cached separately. A cached read token is never used for write methods. Portal resource requests send only `Authorization: Bearer <machine_token>`; the SDK does not send Basic auth, `X-IAM-Client-Id`, `X-Application-Id`, or `X-App-Key` to iam-portal.

```go
portal, err := iam.NewPortalOpenAPIClient(iam.PortalOpenAPIClientConfig{
    Issuer:         "https://iam.example.com",
    PortalEndpoint: "https://portal.example.com",
    ClientID:       "m2m_application_client_id",
    ClientSecret:   mustEnv("IAM_M2M_CLIENT_SECRET"),
})
if err != nil { log.Fatal(err) }

var stats map[string]any
if err := portal.RequestJSON(ctx, http.MethodGet, "/open/v1/stats", nil, &stats); err != nil {
    log.Fatal(err)
}

var createdRole map[string]any
body := map[string]any{"name": "support-admin", "description": "Support admin"}
if err := portal.RequestJSON(ctx, http.MethodPost, "/open/v1/roles", body, &createdRole); err != nil {
    log.Fatal(err)
}
```

For lower-level control, call `GetMachineToken(ctx, iam.PortalOpenAPIReadScope)` or `GetMachineToken(ctx, iam.PortalOpenAPIWriteScope)`. Unsupported or empty scopes fail before any token request is sent.

### Server Registration Grant Management

Registration Grant helpers are server-only and require `registration_grants:read`, `registration_grants:write`, and `registration_grants:redemptions:read` on the M2M client.

```go
created, err := portal.CreateRegistrationGrant(ctx, iam.CreateRegistrationGrantRequest{Type: iam.CreateRegistrationGrantEmailLink}, createKey)
if err != nil { return err }
if !created.SecretAlreadyIssued {
    // Present RegistrationInvitationURL once in your protected management UI.
    // Never log or persist the URL, token, or access code.
}
delivery, err := portal.DeliverRegistrationGrant(ctx, created.Grant.ID,
    iam.RegistrationGrantDeliveryRequest{Recipient: "member@example.test", Locale: "en", Variant: "LINK"}, deliveryKey)
if err != nil { return err }
status, err := portal.GetRegistrationGrantDelivery(ctx, created.Grant.ID, delivery.ID)
if err != nil { return err }
rotated, err := portal.RotateRegistrationGrant(ctx, created.Grant.ID, created.Grant.Version, rotationKey)
if err != nil { return err }
_ = status
_ = rotated
```

Supply a stable, nonblank `Idempotency-Key` (at most 200 characters, no control characters)
for each create, delivery, or rotation command. Reuse it only to recover the same command;
the SDK never automatically retries mutations. A replay sets `SecretAlreadyIssued` and returns
no URL, token, or access code. Rotation requires the last observed grant version. `LINK` delivers
an `EMAIL_LINK` grant and `CODE` delivers an `ACCESS_CODE` grant. Delivery/status responses
contain no invitation credentials. Sending and opening an invitation do not consume a registration use.

## Code generation

`iam-codegen generate` reads the explicit structured manifest locally and emits typed `authz.PermissionKey`
constants. It performs no network request and needs no credentials. Validate/upsert remains a separate explicit
server-only operation.

```bash
go install github.com/axis-iam/vertex-sdk-go/cmd/iam-codegen@v0.1.1

# local manifest → generate Go file
iam-codegen generate \
  --manifest iam-permission-manifest.json \
  --package perms --output internal/perms/permissions.gen.go

# explicit server-only validate/upsert
iam-codegen upload \
  --issuer-endpoint https://iam.example.com \
  --portal-api-endpoint https://portal.example.com \
  --client-id "$IAM_CLIENT_ID" --client-secret "$IAM_CLIENT_SECRET" \
  --manifest iam-permission-manifest.json --mode validate
```

Only validate/upsert requires a WEB/M2M confidential ApplicationClient. Generation is local and manifest-first.

`go:generate` integration:

```go
// internal/perms/permissions.go
//go:generate iam-codegen generate --manifest ../../iam-permission-manifest.json --package perms --output permissions.gen.go
package perms
```

## Testing

Use `iamtest.MockServer` to spin up an httptest-backed IAM server and
`iamtest.NewContext` to inject permissions into business-logic unit tests:

```go
func TestHandler(t *testing.T) {
    ctx := iamtest.NewContext(context.Background(),
        iamtest.WithSubject("u1"),
        iamtest.WithPermissions("posts:read"),
    )
    if !authz.HasPermission(authz.PermissionKey{Resource: "posts", Action: "read"},
        authz.FromContext(ctx).Permissions) {
        t.Fatal("expected allow")
    }
}
```

## Configuration

`New` requires an explicit nonblank `Audience` equal to `Application.resourceAudience`, which is separate from `ApplicationClient.clientId`. It rejects missing audience before discovery. Direct `jwt.NewVerifier` also requires a nonblank audience. HTTP-only `NewClient` needs no JWT audience. The demo programs read `IAM_RESOURCE_AUDIENCE` separately from `IAM_CLIENT_ID`.

`SDKConfig` fields (`Endpoint`, `ClientID`, and `ClientSecret` are required; `New` additionally requires `Audience`):

| Field | Default | Description |
| --- | --- | --- |
| `Endpoint` | — | IAM base URL |
| `ClientID` | — | `ApplicationClient.clientId` for the WEB/M2M confidential client used by this server |
| `ClientSecret` | — | Secret for that WEB/M2M confidential ApplicationClient; required for server-side permission resolution, codegen, and upload |
| `Audience` | — | `Application.resourceAudience`, expected JWT `aud`; required for `New`, never inferred from `ClientID` |
| `Issuer` | `Endpoint` | Expected `iss` claim |
| `JWKSRefresh` | `1h` | JWKS cache TTL |
| `PermissionCacheTTL` | `5m` | role→perms cache TTL |
| `PermissionCacheMax` | `10000` | ristretto max entries |
| `UserProfileCacheTTL` | `1m` | `/api/v1/auth/me/profile` cache TTL |
| `UserProfileCacheMax` | `10000` | profile cache max entries |
| `DisableUserProfileCache` | `false` | disables `SDK.GetMe` cache; `Client.GetMe` is always uncached |
| `ResolveMode` | `OnDemand` | `FullSync` pre-loads at startup |
| `FailMode` | `FailClose` | `FailOpen` returns empty perms on resolver error |
| `HTTPTimeout` | `5s` | per-request timeout |
| `MaxRetries` | `3` | exponential-backoff attempts for transient 5xx |

## Modules

| Path | Purpose |
| --- | --- |
| `github.com/axis-iam/vertex-sdk-go` | core types, config, JWT, authz, middleware |
| `github.com/axis-iam/vertex-sdk-go/chi` | chi helpers |
| `github.com/axis-iam/vertex-sdk-go/gin` | gin.HandlerFunc adapters |
| `github.com/axis-iam/vertex-sdk-go/echo` | echo.MiddlewareFunc adapters |
| `github.com/axis-iam/vertex-sdk-go/iamtest` | testing helpers |
| `github.com/axis-iam/vertex-sdk-go/cmd/iam-codegen` | CLI |

Adapter submodules carry their own `go.mod` so callers who adopt chi do not
pull the gin / echo dependency tree (or vice versa).

## Development

## Server Authorization Management

`PortalOpenAPIClient` provides typed Application-scoped Role, Permission, role-permission, and user-role helpers. Load M2M credentials from the environment, request only the exact family scopes, and preserve returned quoted ETags:

```go
role, err := portal.CreateRole(ctx, iam.CreateRoleRequest{Key: "support", Name: "Support"}, &iam.AuthorizationCreateOptions{IdempotencyKey: requestID})
role, err = portal.UpdateRole(ctx, role.ID, iam.UpdateRoleRequest{Name: ptr("Support agents")}, role.ETag)
```

```bash
go test ./...                 # unit tests
go test -race ./...           # race detector (requires CGO)
go vet ./...
golangci-lint run ./...
```

The `cmd/iam-codegen` binary is released with [GoReleaser](./.goreleaser.yaml).

## License

Apache 2.0 © axis-iam

## Safe current-user context

Call `client.GetCurrentUser(ctx, accessToken)` explicitly with a user bearer to read
`GET /api/v1/auth/me`. This API returns identity and `authenticationContext`,
including Application/client/session bindings, nullable Workspace/Organization,
selection requirement, authentication time/methods, assurance and impersonation.
Null email, an unselected Workspace and empty method lists are valid. Missing
required bindings, omitted nullable fields and malformed context are errors.
Metadata is display data, never an authorization source. This call sends only
the bearer, without a client secret, and does not decode token bytes or alter
request-local JWT verification. HTTP 401/403/dependency failures propagate as
errors; no anonymous or empty-user success is synthesized.

The existing profile methods continue to read `/api/v1/auth/me/profile`; use the
new current-user method for the explicit safe authentication context. No unified
BFF/transaction transport or new machine authorization API is implied.

Current-account logout revokes the authenticated OAuth token/session using only the Access Token. No Direct refresh-token body or Direct login/refresh fallback is supported.

## Headless Account Security

Typed current-user identifier, login-method, identity-operation and MFA-operation APIs are
available through the existing public client. See [the headless operation guide](docs/account-security.md)
for the full method/route map, explicit proof execution, one-time material delivery, typed errors,
idempotent creation and lost-response recovery. These are not M2M administration or browser OAuth helpers.

The headless account-security guide also covers authenticated identifier-management capabilities
and the nullable, adapter-returned LINK target presentation; neither triggers browser orchestration.

The account-security guide includes the typed live recovery-code remainder read (not generation-time count).
## Application resource machine JWTs

Create an `APPLICATION_RESOURCE` M2M client inside its target Application and grant existing Permission keys
independently of user roles. From trusted server code call
`NewClientCredentialsTokenClient(issuer, clientID, secret, []string{"orders:read"})`, then
`RequestToken(ctx)`. Send only the resulting `AccessToken` as Bearer to the intended resource; never log it.
Scopes must be explicit, nonempty, exact and currently granted. There is no refresh token or target override.

Configure `SDKConfig` with trusted `Issuer`, `Endpoint`, resource `Audience`, and `AllowMachineTokens: true`.
The default rejects machine tokens. ES256 machine JWTs require exact machine claims and a 300 second lifetime,
with 30 seconds of clock skew. `authz.MachineFromContext` is separate from user context; `MustUser` rejects machines.
Protect resource handlers with `middleware.RequireMachineScope("orders:read")` and user routes with
`middleware.RequireUser()`. Existing chi/gin/echo adapters expose the corresponding guards. Machine authorization
uses verified exact scopes without user-role resolution. Missing/invalid tokens return 401, missing scope/user-only
access returns 403, and unavailable trusted keys return 503. These JWT settings do not enable Opaque verification;
for Opaque or mixed-format APIs, explicitly configure `AcceptedTokenFormats` and `Introspection` as described above.
