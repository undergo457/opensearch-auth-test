package main

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// RemoteJWKS fetches and caches an upstream JWKS (Keycloak). It keeps the raw
// key objects so they can be re-published unchanged by the proxied JWKS
// endpoint, and the parsed signing keys for token validation.
type RemoteJWKS struct {
	url    string
	ttl    time.Duration
	client *http.Client

	mu        sync.Mutex
	raw       []json.RawMessage
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
	lastTry   time.Time
}

func NewRemoteJWKS(url string, ttl time.Duration) *RemoteJWKS {
	return &RemoteJWKS{url: url, ttl: ttl, client: &http.Client{Timeout: 10 * time.Second}}
}

// Raw returns the upstream key objects, refreshing the cache when stale.
// On fetch failure the last good copy is served.
func (r *RemoteJWKS) Raw(ctx context.Context) ([]json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.fetchedAt) > r.ttl {
		if err := r.refreshLocked(ctx); err != nil && r.raw == nil {
			return nil, err
		}
	}
	return r.raw, nil
}

// Key looks up a signing key by kid. An unknown kid triggers a refresh (at
// most once every 10s) to pick up IdP key rotation.
func (r *RemoteJWKS) Key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stale := time.Since(r.fetchedAt) > r.ttl
	if k, ok := r.keys[kid]; ok && !stale {
		return k, nil
	}
	if stale || time.Since(r.lastTry) > 10*time.Second {
		if err := r.refreshLocked(ctx); err != nil {
			slog.Warn("jwks refresh failed", "url", r.url, "err", err)
		}
	}
	if k, ok := r.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (r *RemoteJWKS) refreshLocked(ctx context.Context) error {
	r.lastTry = time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", r.url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, raw := range set.Keys {
		var jwk JWK
		if err := json.Unmarshal(raw, &jwk); err != nil {
			continue
		}
		pub, err := jwk.PublicKey()
		if err != nil {
			continue // e.g. RSA-OAEP encryption keys
		}
		keys[jwk.Kid] = pub
	}
	r.raw, r.keys, r.fetchedAt = set.Keys, keys, time.Now()
	slog.Info("jwks refreshed", "url", r.url, "keys", len(set.Keys), "signing_keys", len(keys))
	return nil
}
