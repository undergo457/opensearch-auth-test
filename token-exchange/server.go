package main

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/labstack/echo/v4"
)

type Server struct {
	cfg *Config
	x   *Exchanger
}

func (s *Server) Routes(e *echo.Echo) {
	e.GET("/healthz", func(c echo.Context) error { return c.String(http.StatusOK, "ok") })
	e.GET("/.well-known/openid-configuration", s.discovery)
	e.GET("/.well-known/oauth-authorization-server", s.discovery)
	e.GET("/.well-known/jwks.json", s.jwks)
	e.GET("/jwks", s.jwks)
	e.POST("/oauth2/token", s.token)
	e.POST("/token", s.token)
}

// discovery publishes RFC 8414 metadata. OpenSearch's openid auth domain
// reads jwks_uri from here, which is how it learns the merged key set.
func (s *Server) discovery(c echo.Context) error {
	authMethods := []string{"client_secret_basic", "client_secret_post"}
	if !s.cfg.RequireClientAuth {
		authMethods = append(authMethods, "none")
	}
	return c.JSON(http.StatusOK, map[string]any{
		"issuer":                                s.cfg.Issuer,
		"token_endpoint":                        s.cfg.Issuer + "/oauth2/token",
		"jwks_uri":                              s.cfg.Issuer + "/.well-known/jwks.json",
		"grant_types_supported":                 []string{GrantTypeTokenExchange},
		"token_endpoint_auth_methods_supported": authMethods,
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"subject_types_supported":               []string{"public"},
		"response_types_supported":              []string{"token"},
		"claims_supported":                      []string{"sub", "preferred_username", "groups", "session_id", "act", "scope", "client_id"},
		// Non-standard: advertise the upstream issuer whose keys are merged in.
		"upstream_issuers": []string{s.cfg.KeycloakIssuer},
	})
}

// jwks serves the proxied JWKS: Keycloak's keys followed by our own.
func (s *Server) jwks(c echo.Context) error {
	upstream, err := s.x.upstream.Raw(c.Request().Context())
	if err != nil {
		slog.Error("upstream jwks unavailable", "err", err)
	}
	ours, _ := json.Marshal(s.x.key.JWK)
	keys := make([]json.RawMessage, 0, len(upstream)+1)
	for _, k := range upstream {
		if keyIDOf(k) != s.x.key.Kid {
			keys = append(keys, k)
		}
	}
	keys = append(keys, ours)
	c.Response().Header().Set("Cache-Control", "public, max-age=60")
	return c.JSON(http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) token(c echo.Context) error {
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Pragma", "no-cache")

	form, err := c.FormParams()
	if err != nil {
		return writeErr(c, oauthErr(400, "invalid_request", "could not parse form body"))
	}
	if ct := c.Request().Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return writeErr(c, oauthErr(400, "invalid_request", "Content-Type must be application/x-www-form-urlencoded"))
	}

	clientID, oerr := s.authenticateClient(c.Request(), form)
	if oerr != nil {
		return writeErr(c, oerr)
	}
	c.Set("client_id", clientID)

	req, oerr := ParseExchangeRequest(form)
	if oerr != nil {
		return writeErr(c, oerr)
	}
	if req.SessionID != "" {
		c.Set("session_id", req.SessionID)
	}

	res, oerr := s.x.Exchange(c.Request().Context(), req, clientID)
	if oerr != nil {
		return writeErr(c, oerr)
	}
	c.Set("session_id", res.SessionID)
	c.Set("sub", res.Subject)
	c.Set("groups_issued", len(res.Groups))
	return c.JSON(http.StatusOK, res.Response)
}

// authenticateClient implements client_secret_basic and client_secret_post
// (RFC 6749 §2.3.1).
func (s *Server) authenticateClient(r *http.Request, form url.Values) (string, *OAuthError) {
	id, secret, basic := r.BasicAuth()
	if basic {
		// Credentials are form-urlencoded before being base64'd.
		if v, err := url.QueryUnescape(id); err == nil {
			id = v
		}
		if v, err := url.QueryUnescape(secret); err == nil {
			secret = v
		}
		if form.Get("client_secret") != "" {
			return "", oauthErr(400, "invalid_request", "multiple client authentication methods")
		}
	} else {
		id, secret = form.Get("client_id"), form.Get("client_secret")
	}

	if id == "" {
		if s.cfg.RequireClientAuth {
			return "", invalidClient()
		}
		return "", nil
	}
	want, known := s.cfg.Clients[id]
	if !known {
		if !s.cfg.RequireClientAuth && secret == "" {
			return id, nil // public client
		}
		return "", invalidClient()
	}
	if subtle.ConstantTimeCompare([]byte(secret), []byte(want)) != 1 {
		return "", invalidClient()
	}
	return id, nil
}

func invalidClient() *OAuthError {
	return oauthErr(401, "invalid_client", "client authentication failed")
}

func writeErr(c echo.Context, e *OAuthError) error {
	if e.Code == "invalid_client" {
		c.Response().Header().Set("WWW-Authenticate", `Basic realm="token-exchange"`)
	}
	c.Set("oauth_error", e.Code)
	return c.JSON(e.Status, e)
}
