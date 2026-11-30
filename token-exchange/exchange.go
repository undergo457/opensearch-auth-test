package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// RFC 8693 identifiers.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
)

// Claims this service owns; metadata may not overwrite them.
var reservedClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope", "groups",
	"client_id", "act", "session_id", "preferred_username", "subject_issuer"}

// OAuthError is an RFC 6749 §5.2 error response.
type OAuthError struct {
	Status      int    `json:"-"`
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Description }

func oauthErr(status int, code, format string, args ...any) *OAuthError {
	return &OAuthError{Status: status, Code: code, Description: fmt.Sprintf(format, args...)}
}

// ExchangeRequest is the parsed form body of a token-exchange request.
type ExchangeRequest struct {
	GrantType          string
	SubjectToken       string
	SubjectTokenType   string
	ActorToken         string
	ActorTokenType     string
	RequestedTokenType string
	Audience           []string
	Resource           []string
	Scope              []string
	ScopeGiven         bool

	// Extensions.
	SessionID   string
	Groups      []string // downscope limit
	GroupsGiven bool
	Metadata    map[string]any
}

// ParseExchangeRequest reads RFC 8693 parameters plus the session_id,
// groups and metadata extensions from a form.
func ParseExchangeRequest(form url.Values) (*ExchangeRequest, *OAuthError) {
	r := &ExchangeRequest{
		GrantType:          form.Get("grant_type"),
		SubjectToken:       form.Get("subject_token"),
		SubjectTokenType:   form.Get("subject_token_type"),
		ActorToken:         form.Get("actor_token"),
		ActorTokenType:     form.Get("actor_token_type"),
		RequestedTokenType: form.Get("requested_token_type"),
		Audience:           form["audience"],
		Resource:           form["resource"],
		SessionID:          strings.TrimSpace(form.Get("session_id")),
	}
	if r.GrantType != GrantTypeTokenExchange {
		if r.GrantType == "" {
			return nil, oauthErr(400, "invalid_request", "missing grant_type")
		}
		return nil, oauthErr(400, "unsupported_grant_type", "only %s is supported", GrantTypeTokenExchange)
	}
	if r.SubjectToken == "" {
		return nil, oauthErr(400, "invalid_request", "missing subject_token")
	}
	if r.SubjectTokenType == "" {
		return nil, oauthErr(400, "invalid_request", "missing subject_token_type")
	}
	if !isJWTType(r.SubjectTokenType) {
		return nil, oauthErr(400, "invalid_request", "unsupported subject_token_type %q", r.SubjectTokenType)
	}
	if r.ActorToken != "" && r.ActorTokenType == "" {
		return nil, oauthErr(400, "invalid_request", "actor_token_type is required with actor_token")
	}
	if r.ActorToken == "" && r.ActorTokenType != "" {
		return nil, oauthErr(400, "invalid_request", "actor_token_type given without actor_token")
	}
	if r.ActorToken != "" && !isJWTType(r.ActorTokenType) {
		return nil, oauthErr(400, "invalid_request", "unsupported actor_token_type %q", r.ActorTokenType)
	}
	switch r.RequestedTokenType {
	case "", TokenTypeAccessToken, TokenTypeJWT:
	default:
		return nil, oauthErr(400, "invalid_request", "unsupported requested_token_type %q", r.RequestedTokenType)
	}
	for _, res := range r.Resource {
		if u, err := url.Parse(res); err != nil || !u.IsAbs() || u.Fragment != "" {
			return nil, oauthErr(400, "invalid_target", "resource %q must be an absolute URI without fragment", res)
		}
	}
	if s, ok := form["scope"]; ok {
		r.ScopeGiven = true
		r.Scope = strings.Fields(strings.Join(s, " "))
	}
	if g, ok := form["groups"]; ok {
		r.GroupsGiven = true
		r.Groups = uniq(splitList(strings.Join(g, ",")))
	}
	if len(r.SessionID) > 256 {
		return nil, oauthErr(400, "invalid_request", "session_id too long")
	}
	if m := form.Get("metadata"); m != "" {
		if len(m) > 4096 {
			return nil, oauthErr(400, "invalid_request", "metadata too large")
		}
		if err := json.Unmarshal([]byte(m), &r.Metadata); err != nil {
			return nil, oauthErr(400, "invalid_request", "metadata must be a JSON object: %v", err)
		}
		for k := range r.Metadata {
			if slices.Contains(reservedClaims, k) {
				return nil, oauthErr(400, "invalid_request", "metadata key %q is reserved", k)
			}
		}
	}
	return r, nil
}

func isJWTType(t string) bool {
	return t == TokenTypeAccessToken || t == TokenTypeJWT || t == TokenTypeIDToken
}

// TokenResponse is the RFC 8693 §2.2.1 success response.
type TokenResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

// Exchanger validates subject tokens and mints new ones.
type Exchanger struct {
	cfg      *Config
	key      *SigningKey
	upstream *RemoteJWKS
	now      func() time.Time
}

// ExchangeResult carries the response plus facts worth logging.
type ExchangeResult struct {
	Response  *TokenResponse
	Subject   string
	SessionID string
	Groups    []string
}

func (x *Exchanger) Exchange(ctx context.Context, req *ExchangeRequest, clientID string) (*ExchangeResult, *OAuthError) {
	subject, err := x.validate(ctx, req.SubjectToken)
	if err != nil {
		return nil, oauthErr(400, "invalid_grant", "subject_token: %v", err)
	}
	if len(x.cfg.SubjectAudiences) > 0 && !intersects(audiences(subject), x.cfg.SubjectAudiences) {
		return nil, oauthErr(400, "invalid_grant", "subject_token audience not accepted")
	}

	var actor jwt.MapClaims
	if req.ActorToken != "" {
		if actor, err = x.validate(ctx, req.ActorToken); err != nil {
			return nil, oauthErr(400, "invalid_grant", "actor_token: %v", err)
		}
	}

	// Audience / resource.
	aud := append(slices.Clone(req.Audience), req.Resource...)
	if len(aud) == 0 {
		aud = []string{x.cfg.DefaultAudience}
	}
	if len(x.cfg.AllowedAudiences) > 0 {
		for _, a := range aud {
			if !slices.Contains(x.cfg.AllowedAudiences, a) {
				return nil, oauthErr(400, "invalid_target", "audience %q is not allowed", a)
			}
		}
	}

	// Scope: the result can only narrow the subject's scope.
	subjectScope := strings.Fields(claimString(subject, "scope"))
	scope := subjectScope
	if req.ScopeGiven {
		for _, s := range req.Scope {
			if !slices.Contains(subjectScope, s) {
				return nil, oauthErr(400, "invalid_scope", "scope %q exceeds the subject token's scope", s)
			}
		}
		scope = req.Scope
	}

	// Groups: the requested list is an upper bound on what the new token holds.
	held := claimGroups(subject)
	groups := held
	if req.GroupsGiven {
		groups = make([]string, 0, len(req.Groups))
		for _, g := range held {
			if slices.Contains(req.Groups, g) {
				groups = append(groups, g)
			}
		}
	}

	// Session id: explicit parameter wins, otherwise carry forward.
	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = claimString(subject, "session_id")
	}

	now := x.now()
	exp := now.Add(x.cfg.TokenTTL)
	if se, err := subject.GetExpirationTime(); err == nil && se != nil && se.Before(exp) {
		exp = se.Time
	}

	claims := jwt.MapClaims{}
	for k, v := range req.Metadata {
		claims[k] = v
	}
	for _, k := range []string{"preferred_username", "email", "name", "given_name", "family_name"} {
		if v, ok := subject[k]; ok {
			claims[k] = v
		}
	}
	sub, _ := subject.GetSubject()
	if sub == "" {
		sub = claimString(subject, "preferred_username")
	}
	if _, ok := claims["preferred_username"]; !ok && sub != "" {
		claims["preferred_username"] = sub
	}
	subIss, _ := subject.GetIssuer()
	claims["iss"] = x.cfg.Issuer
	claims["sub"] = sub
	claims["aud"] = audClaim(aud)
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["exp"] = exp.Unix()
	claims["jti"] = randomID()
	claims["groups"] = groups
	claims["subject_issuer"] = subIss
	if clientID != "" {
		claims["client_id"] = clientID
	}
	if len(scope) > 0 {
		claims["scope"] = strings.Join(scope, " ")
	}
	if sessionID != "" {
		claims["session_id"] = sessionID
	}
	if actor != nil {
		act := map[string]any{}
		if s, _ := actor.GetSubject(); s != "" {
			act["sub"] = s
		}
		if i, _ := actor.GetIssuer(); i != "" {
			act["iss"] = i
		}
		if prev, ok := actor["act"]; ok { // RFC 8693 §4.1 delegation chain
			act["act"] = prev
		}
		claims["act"] = act
	} else if prev, ok := subject["act"]; ok {
		claims["act"] = prev
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = x.key.Kid
	tok.Header["typ"] = "JWT"
	signed, err := tok.SignedString(x.key.Private)
	if err != nil {
		return nil, oauthErr(500, "server_error", "signing failed")
	}

	issued := req.RequestedTokenType
	if issued == "" {
		issued = TokenTypeAccessToken
	}
	resp := &TokenResponse{
		AccessToken:     signed,
		IssuedTokenType: issued,
		TokenType:       "Bearer",
		ExpiresIn:       int64(exp.Sub(now).Seconds()),
	}
	if len(scope) > 0 {
		resp.Scope = strings.Join(scope, " ")
	}
	return &ExchangeResult{Response: resp, Subject: sub, SessionID: sessionID, Groups: groups}, nil
}

// validate verifies a JWT issued by Keycloak or by this service.
func (x *Exchanger) validate(ctx context.Context, raw string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		iss, _ := claims.GetIssuer()
		kid, _ := t.Header["kid"].(string)
		switch iss {
		case x.cfg.Issuer:
			if kid != x.key.Kid {
				return nil, fmt.Errorf("unknown kid %q", kid)
			}
			return &x.key.Private.PublicKey, nil
		case x.cfg.KeycloakIssuer:
			return x.upstream.Key(ctx, kid)
		default:
			return nil, fmt.Errorf("untrusted issuer %q", iss)
		}
	},
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(x.now),
		jwt.WithLeeway(30*time.Second),
	)
	if err != nil {
		return nil, err
	}
	return claims, nil
}

func claimString(c jwt.MapClaims, k string) string {
	s, _ := c[k].(string)
	return s
}

// claimGroups reads the "groups" claim, stripping the leading "/" Keycloak
// adds when the group mapper emits full paths.
func claimGroups(c jwt.MapClaims) []string {
	var out []string
	switch v := c["groups"].(type) {
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok {
				out = append(out, strings.TrimPrefix(s, "/"))
			}
		}
	case string:
		out = splitList(v)
	}
	return uniq(out)
}

func audiences(c jwt.MapClaims) []string {
	a, _ := c.GetAudience()
	return a
}

func audClaim(a []string) any {
	if len(a) == 1 {
		return a[0]
	}
	return a
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func uniq(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok && s != "" {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
