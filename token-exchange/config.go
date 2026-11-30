package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Config is loaded from environment variables (see README.md for the full list).
type Config struct {
	Listen string

	// Issuer is the "iss" of tokens minted by this service. The discovery
	// document and jwks_uri are derived from it, so it must be reachable by
	// whoever validates the tokens (OpenSearch).
	Issuer string

	// Upstream IdP (Keycloak).
	KeycloakIssuer  string
	KeycloakJWKSURL string
	JWKSCacheTTL    time.Duration

	SigningKeyFile string
	TokenTTL       time.Duration

	DefaultAudience  string
	AllowedAudiences []string // empty = any audience allowed

	// Clients allowed to call the token endpoint (client_id -> secret).
	Clients           map[string]string
	RequireClientAuth bool

	// Optional: the subject token must carry one of these audiences.
	SubjectAudiences []string
}

func LoadConfig() (*Config, error) {
	c := &Config{
		Listen:            env("TES_LISTEN", ":8080"),
		Issuer:            strings.TrimRight(env("TES_ISSUER", "http://token-exchange:8080"), "/"),
		KeycloakIssuer:    env("TES_KEYCLOAK_ISSUER", "http://localhost:8080/realms/opensearch"),
		KeycloakJWKSURL:   env("TES_KEYCLOAK_JWKS_URL", "http://keycloak:8080/realms/opensearch/protocol/openid-connect/certs"),
		SigningKeyFile:    env("TES_SIGNING_KEY_FILE", "/data/signing-key.pem"),
		DefaultAudience:   env("TES_DEFAULT_AUDIENCE", "opensearch"),
		AllowedAudiences:  splitList(env("TES_ALLOWED_AUDIENCES", "")),
		SubjectAudiences:  splitList(env("TES_SUBJECT_AUDIENCES", "")),
		RequireClientAuth: env("TES_REQUIRE_CLIENT_AUTH", "true") == "true",
		Clients:           map[string]string{},
	}
	var err error
	if c.TokenTTL, err = time.ParseDuration(env("TES_TOKEN_TTL", "15m")); err != nil {
		return nil, fmt.Errorf("TES_TOKEN_TTL: %w", err)
	}
	if c.JWKSCacheTTL, err = time.ParseDuration(env("TES_JWKS_CACHE_TTL", "5m")); err != nil {
		return nil, fmt.Errorf("TES_JWKS_CACHE_TTL: %w", err)
	}
	for _, pair := range splitList(env("TES_CLIENTS", "")) {
		id, secret, ok := strings.Cut(pair, ":")
		if !ok || id == "" {
			return nil, fmt.Errorf("TES_CLIENTS: entry %q must be client_id:secret", pair)
		}
		c.Clients[id] = secret
	}
	if c.RequireClientAuth && len(c.Clients) == 0 {
		return nil, fmt.Errorf("TES_REQUIRE_CLIENT_AUTH=true but TES_CLIENTS is empty")
	}
	return c, nil
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

// splitList splits on commas and whitespace, dropping empties.
func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
}
