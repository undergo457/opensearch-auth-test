package main

import (
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// SessionHeader is the request header the gateway sets for OpenSearch. The
// OpenSearch audit log records REST headers (audit_rest_request_headers), so
// the session id ends up in every audit line for the request.
const SessionHeader = "X-Session-Id"

// runGateway is a reverse proxy in front of OpenSearch. OpenSearch's audit
// log cannot include arbitrary JWT claims, but it does log request headers, so
// the gateway copies the JWT's session_id claim (falling back to Keycloak's
// "sid") into X-Session-Id. The token is NOT verified here: OpenSearch still
// authenticates it, so a forged token fails authentication anyway.
func runGateway() {
	listen := env("GW_LISTEN", ":9201")
	upstream, err := url.Parse(env("GW_UPSTREAM", "https://opensearch:9200"))
	if err != nil {
		slog.Error("GW_UPSTREAM", "err", err)
		os.Exit(1)
	}
	insecure := env("GW_UPSTREAM_INSECURE", "true") == "true"

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.SetXForwarded()
			r.Out.Host = r.In.Host
			r.Out.Header.Del(SessionHeader) // never trust a client-supplied value
			if sid := sessionFromAuthorization(r.In.Header.Get("Authorization")); sid != "" {
				r.Out.Header.Set(SessionHeader, sid)
			}
		},
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // demo certs
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     90 * time.Second,
		},
		FlushInterval: -1,
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_gateway/healthz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		proxy.ServeHTTP(rec, r)
		attrs := []any{"method", r.Method, "path", r.URL.Path, "status", rec.status,
			"latency_ms", time.Since(start).Milliseconds()}
		if sid := sessionFromAuthorization(r.Header.Get("Authorization")); sid != "" {
			attrs = append(attrs, "session_id", sid)
		}
		slog.Info("proxy", attrs...)
	})

	slog.Info("gateway listening", "addr", listen, "upstream", upstream.String())
	srv := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 1 << 20}
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("gateway", "err", err)
		os.Exit(1)
	}
}

// sessionFromAuthorization extracts session_id (or sid) from an unverified
// Bearer JWT payload.
func sessionFromAuthorization(h string) string {
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := b64.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var c struct {
		SessionID string `json:"session_id"`
		SID       string `json:"sid"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return ""
	}
	sid := c.SessionID
	if sid == "" {
		sid = c.SID
	}
	// Keep it header-safe.
	if len(sid) > 256 || strings.ContainsAny(sid, "\r\n") {
		return ""
	}
	return sid
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
