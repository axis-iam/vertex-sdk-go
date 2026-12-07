package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"

	iam "github.com/axis-iam/vertex-sdk-go"
	"github.com/axis-iam/vertex-sdk-go/authz"
	iamchi "github.com/axis-iam/vertex-sdk-go/chi"
	iamecho "github.com/axis-iam/vertex-sdk-go/echo"
	iamgin "github.com/axis-iam/vertex-sdk-go/gin"
	iamjwt "github.com/axis-iam/vertex-sdk-go/jwt"
	"github.com/axis-iam/vertex-sdk-go/middleware"
	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/labstack/echo/v4"
)

type credentials struct {
	Client struct {
		ClientID string `json:"clientId"`
	} `json:"client"`
	Secret string `json:"clientSecret"`
}

type application struct {
	App struct {
		Audience string `json:"resourceAudience"`
	} `json:"app"`
	Caller   credentials `json:"caller"`
	Resource credentials `json:"resource"`
}

type fixture struct {
	Issuer        string      `json:"issuer"`
	Primary       application `json:"primary"`
	Other         application `json:"other"`
	ControlPython string      `json:"controlPython"`
	ControlScript string      `json:"controlScript"`
}

func control(input fixture, operation string, arguments ...string) {
	command := append([]string{input.ControlScript, "control", operation}, arguments...)
	must(exec.Command(input.ControlPython, command...).Run())
}

func must(err error) {
	if err != nil {
		panic("resource M2M operation failed")
	}
}

func tokenFor(issuer string, account credentials) string {
	caller, err := iam.NewClientCredentialsTokenClient(issuer, account.Client.ClientID, account.Secret, []string{"orders:read"})
	must(err)
	token, err := caller.RequestToken(context.Background())
	must(err)
	return token.AccessToken
}

func requests(handler http.Handler, token string, other string) {
	server := httptest.NewServer(handler)
	defer server.Close()
	for _, test := range []struct {
		path, token string
		status      int
	}{
		{"/read", token, 200}, {"/write", token, 403}, {"/user", token, 403}, {"/read", "", 401},
		{"/read", "invalid", 401}, {"/read", other, 401}, {"/read", "", 401}, {"/read", token, 200},
	} {
		request, err := http.NewRequest("GET", server.URL+test.path, nil)
		must(err)
		if test.token != "" {
			request.Header.Set("Authorization", "Bearer "+test.token)
		}
		response, err := http.DefaultClient.Do(request)
		must(err)
		response.Body.Close()
		if response.StatusCode != test.status {
			panic(fmt.Sprintf("%s returned %d, expected %d", test.path, response.StatusCode, test.status))
		}
	}
}

func main() {
	payload, err := os.ReadFile(os.Getenv("RESOURCE_M2M_FIXTURE"))
	must(err)
	var input fixture
	must(json.Unmarshal(payload, &input))
	for _, format := range []string{"JWT", "OPAQUE", "JWT"} {
		control(input, format)
		control(input, format, "--group", "other")
		token, other := tokenFor(input.Issuer, input.Primary.Caller), tokenFor(input.Issuer, input.Other.Caller)
		sdk, err := iam.New(&iam.SDKConfig{Endpoint: input.Issuer, Issuer: input.Issuer, Audience: input.Primary.App.Audience,
			ClientID: input.Primary.Resource.Client.ClientID, ClientSecret: input.Primary.Resource.Secret, AllowMachineTokens: true,
			AcceptedTokenFormats: []string{"JWT", "OPAQUE"}, Introspection: &iamjwt.IntrospectionOptions{
				Endpoint: input.Issuer + "/oauth2/introspect", ClientID: input.Primary.Resource.Client.ClientID, ClientSecret: input.Primary.Resource.Secret}})
		must(err)
		verified, err := sdk.Verifier().Verify(context.Background(), token)
		must(err)
		if !verified.IsMachine() {
			panic("machine identity missing")
		}
		handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if authz.FromContext(request.Context()) != nil || authz.MachineFromContext(request.Context()) == nil {
				panic("confused identity")
			}
			writer.WriteHeader(200)
		})
		mux := http.NewServeMux()
		mux.Handle("/read", middleware.RequireMachineScope("orders:read")(handler))
		mux.Handle("/write", middleware.RequireMachineScope("orders:write")(handler))
		mux.Handle("/user", middleware.RequireUser()(handler))
		requests(sdk.Authenticate()(mux), token, other)
		router := chi.NewRouter()
		router.Use(iamchi.Authenticate(sdk))
		router.With(iamchi.RequireMachineScope("orders:read")).Get("/read", handler)
		router.With(iamchi.RequireMachineScope("orders:write")).Get("/write", handler)
		router.With(iamchi.RequireUser()).Get("/user", handler)
		requests(router, token, other)
		gin.SetMode(gin.ReleaseMode)
		ginRouter := gin.New()
		ginRouter.Use(iamgin.Authenticate(sdk))
		ginHandler := func(ctx *gin.Context) {
			if authz.FromContext(ctx.Request.Context()) != nil {
				panic("machine in user context")
			}
			ctx.Status(200)
		}
		ginRouter.GET("/read", iamgin.RequireMachineScope("orders:read"), ginHandler)
		ginRouter.GET("/write", iamgin.RequireMachineScope("orders:write"), ginHandler)
		ginRouter.GET("/user", iamgin.RequireUser(), ginHandler)
		requests(ginRouter, token, other)
		echoRouter := echo.New()
		echoRouter.Use(iamecho.Authenticate(sdk))
		echoHandler := func(ctx echo.Context) error { return ctx.NoContent(200) }
		echoRouter.GET("/read", echoHandler, iamecho.RequireMachineScope("orders:read"))
		echoRouter.GET("/write", echoHandler, iamecho.RequireMachineScope("orders:write"))
		echoRouter.GET("/user", echoHandler, iamecho.RequireUser())
		requests(echoRouter, token, other)
		keys, err := iamjwt.NewJWKSProvider(iamjwt.JWKSOptions{URL: "http://localhost:1/oauth2/jwks"})
		must(err)
		verifier, err := iamjwt.NewVerifier(iamjwt.VerifierOptions{JWKS: keys, Issuer: input.Issuer, Audience: input.Primary.App.Audience, AllowMachineTokens: true,
			AcceptedTokenFormats: []string{"JWT", "OPAQUE"}, Introspection: &iamjwt.IntrospectionOptions{
				Endpoint: "http://localhost:1/oauth2/introspect", ClientID: input.Primary.Resource.Client.ClientID, ClientSecret: input.Primary.Resource.Secret}})
		must(err)
		outage := httptest.NewServer(middleware.Auth(middleware.AuthConfig{Verifier: verifier})(handler))
		defer outage.Close()
		request, err := http.NewRequest("GET", outage.URL, nil)
		must(err)
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(request)
		must(err)
		response.Body.Close()
		if response.StatusCode != 503 {
			panic("key dependency failure must be 503")
		}
		if format == "OPAQUE" {
			strict := httptest.NewServer(sdk.Authenticate()(mux))
			check := func(bearer string, expected int) {
				request, err := http.NewRequest("GET", strict.URL+"/read", nil)
				must(err)
				request.Header.Set("Authorization", "Bearer "+bearer)
				response, err := http.DefaultClient.Do(request)
				must(err)
				response.Body.Close()
				if response.StatusCode != expected {
					panic(fmt.Sprintf("strict state: %d expected %d", response.StatusCode, expected))
				}
			}
			check("av_at_v1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 401)
			control(input, "unlicense", "--client", "resource")
			check(token, 503)
			control(input, "license", "--client", "resource")
			check(token, 200)
			revoke, err := http.NewRequest("POST", input.Issuer+"/oauth2/revoke", strings.NewReader(url.Values{"token": {token}}.Encode()))
			must(err)
			revoke.SetBasicAuth(input.Primary.Caller.Client.ClientID, input.Primary.Caller.Secret)
			revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			revoked, err := http.DefaultClient.Do(revoke)
			must(err)
			revoked.Body.Close()
			if revoked.StatusCode != 200 {
				panic("token revocation failed")
			}
			check(token, 401)
			token = tokenFor(input.Issuer, input.Primary.Caller)
			check(token, 200)
			control(input, "expire")
			check(token, 401)
			token = tokenFor(input.Issuer, input.Primary.Caller)
			control(input, "disable")
			check(token, 401)
			control(input, "enable")
			check(token, 401)
			strict.Close()
		}
	}
	fmt.Println("Installed Go modules: net/http, chi, gin, echo real JWT/Opaque/JWT requests PASS; credentials redacted")
}
