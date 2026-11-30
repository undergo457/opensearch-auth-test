package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

const kcIssuer = "http://kc.test/realms/opensearch"

type fixture struct {
	t     *testing.T
	e     *echo.Echo
	srv   *Server
	kcKey *rsa.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	kcKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{
			map[string]string{"kty": "RSA", "kid": "kc1", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(kcKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(kcKey.E)).Bytes())},
			map[string]string{"kty": "RSA", "kid": "kc-enc", "use": "enc", "n": "AQAB", "e": "AQAB"},
		}})
	}))
	t.Cleanup(kc.Close)

	cfg := &Config{
		Issuer: "http://tes.test", KeycloakIssuer: kcIssuer, KeycloakJWKSURL: kc.URL,
		JWKSCacheTTL: time.Minute, TokenTTL: 15 * time.Minute, DefaultAudience: "opensearch",
		Clients: map[string]string{"cli": "s3cret"}, RequireClientAuth: true,
	}
	key, _, err := LoadOrCreateSigningKey(filepath.Join(t.TempDir(), "k.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{cfg: cfg, x: &Exchanger{cfg: cfg, key: key, upstream: NewRemoteJWKS(kc.URL, time.Minute), now: time.Now}}
	e := echo.New()
	srv.Routes(e)
	return &fixture{t: t, e: e, srv: srv, kcKey: kcKey}
}

func (f *fixture) kcToken(claims jwt.MapClaims) string {
	base := jwt.MapClaims{"iss": kcIssuer, "sub": "u-1", "preferred_username": "alice",
		"exp": time.Now().Add(time.Hour).Unix(), "scope": "openid profile email",
		"groups": []string{"A1000", "A1001", "A1002"}}
	for k, v := range claims {
		base[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, base)
	tok.Header["kid"] = "kc1"
	s, err := tok.SignedString(f.kcKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fixture) post(form url.Values, auth bool) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if auth {
		req.SetBasicAuth("cli", "s3cret")
	}
	rec := httptest.NewRecorder()
	f.e.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}

func exchangeForm(subject string, extra ...string) url.Values {
	v := url.Values{"grant_type": {GrantTypeTokenExchange}, "subject_token": {subject},
		"subject_token_type": {TokenTypeAccessToken}}
	for i := 0; i+1 < len(extra); i += 2 {
		v.Add(extra[i], extra[i+1])
	}
	return v
}

func (f *fixture) parse(tok string) jwt.MapClaims {
	c := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(tok, c, func(*jwt.Token) (any, error) {
		return &f.srv.x.key.Private.PublicKey, nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func TestExchangeDownscopeAndSession(t *testing.T) {
	f := newFixture(t)
	rec, body := f.post(exchangeForm(f.kcToken(nil),
		"groups", "A1000,A1002", "groups", "A9999", "session_id", "sess-42",
		"scope", "openid profile", "audience", "opensearch", "metadata", `{"tenant":"blue"}`), true)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if body["issued_token_type"] != TokenTypeAccessToken || body["token_type"] != "Bearer" {
		t.Fatalf("bad response %v", body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
	c := f.parse(body["access_token"].(string))
	if g := claimGroups(c); !slices.Equal(g, []string{"A1000", "A1002"}) {
		t.Fatalf("groups = %v", g)
	}
	if c["session_id"] != "sess-42" || c["scope"] != "openid profile" || c["tenant"] != "blue" ||
		c["preferred_username"] != "alice" || c["iss"] != "http://tes.test" || c["client_id"] != "cli" {
		t.Fatalf("claims = %v", c)
	}

	// Re-exchanging our own token carries the session forward and can only narrow further.
	rec, body = f.post(exchangeForm(body["access_token"].(string), "groups", "A1001,A1002"), true)
	if rec.Code != 200 {
		t.Fatalf("re-exchange %d: %s", rec.Code, rec.Body)
	}
	c = f.parse(body["access_token"].(string))
	if g := claimGroups(c); !slices.Equal(g, []string{"A1002"}) || c["session_id"] != "sess-42" {
		t.Fatalf("re-exchange claims = %v", c)
	}
}

func TestExchangeErrors(t *testing.T) {
	f := newFixture(t)
	good := f.kcToken(nil)
	cases := []struct {
		name   string
		form   url.Values
		auth   bool
		status int
		code   string
	}{
		{"no client auth", exchangeForm(good), false, 401, "invalid_client"},
		{"wrong grant", url.Values{"grant_type": {"password"}}, true, 400, "unsupported_grant_type"},
		{"missing subject type", url.Values{"grant_type": {GrantTypeTokenExchange}, "subject_token": {good}}, true, 400, "invalid_request"},
		{"scope widening", exchangeForm(good, "scope", "admin"), true, 400, "invalid_scope"},
		{"expired", exchangeForm(f.kcToken(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})), true, 400, "invalid_grant"},
		{"bad issuer", exchangeForm(f.kcToken(jwt.MapClaims{"iss": "http://evil"})), true, 400, "invalid_grant"},
		{"garbage", exchangeForm("not.a.jwt"), true, 400, "invalid_grant"},
		{"actor without type", exchangeForm(good, "actor_token", good), true, 400, "invalid_request"},
		{"reserved metadata", exchangeForm(good, "metadata", `{"groups":["x"]}`), true, 400, "invalid_request"},
		{"bad resource", exchangeForm(good, "resource", "relative/path"), true, 400, "invalid_target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, body := f.post(tc.form, tc.auth)
			if rec.Code != tc.status || body["error"] != tc.code {
				t.Fatalf("got %d %v, want %d %s", rec.Code, body, tc.status, tc.code)
			}
		})
	}
}

func TestActorToken(t *testing.T) {
	f := newFixture(t)
	actor := f.kcToken(jwt.MapClaims{"sub": "svc-batch"})
	rec, body := f.post(exchangeForm(f.kcToken(nil), "actor_token", actor, "actor_token_type", TokenTypeJWT,
		"requested_token_type", TokenTypeJWT), true)
	if rec.Code != 200 || body["issued_token_type"] != TokenTypeJWT {
		t.Fatalf("%d %v", rec.Code, body)
	}
	act, _ := f.parse(body["access_token"].(string))["act"].(map[string]any)
	if act["sub"] != "svc-batch" {
		t.Fatalf("act = %v", act)
	}
}

func TestSessionFromAuthorization(t *testing.T) {
	mk := func(claims string) string {
		return "Bearer x." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
	}
	cases := map[string]string{
		mk(`{"session_id":"s1","sid":"kc"}`): "s1",
		mk(`{"sid":"kc"}`):                   "kc",
		mk(`{"session_id":"a\r\nX: y"}`):     "",
		"Basic YWRtaW46eA==":                 "",
		"Bearer not-a-jwt":                   "",
	}
	for in, want := range cases {
		if got := sessionFromAuthorization(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestJWKSMergesUpstream(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	var set struct {
		Keys []JWK `json:"keys"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &set)
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	if !slices.Contains(kids, "kc1") || !slices.Contains(kids, f.srv.x.key.Kid) {
		t.Fatalf("kids = %v", kids)
	}
}
