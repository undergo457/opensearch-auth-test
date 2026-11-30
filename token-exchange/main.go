// Command token-exchange is an RFC 8693 OAuth 2.0 Token Exchange service.
//
// It accepts JWTs issued by Keycloak (or by itself), and mints new RS256 JWTs
// that can carry a session_id and a downscoped list of groups. It also
// publishes a JWKS containing both Keycloak's and its own signing keys, so a
// relying party (OpenSearch) can trust both issuers through one jwks_uri.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	if len(os.Args) > 1 && os.Args[1] == "gateway" {
		runGateway()
		return
	}

	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	key, created, err := LoadOrCreateSigningKey(cfg.SigningKeyFile)
	if err != nil {
		slog.Error("signing key", "err", err)
		os.Exit(1)
	}
	slog.Info("signing key ready", "kid", key.Kid, "generated", created, "file", cfg.SigningKeyFile)

	x := &Exchanger{cfg: cfg, key: key, upstream: NewRemoteJWKS(cfg.KeycloakJWKSURL, cfg.JWKSCacheTTL), now: time.Now}
	srv := &Server{cfg: cfg, x: x}

	e := echo.New()
	e.HideBanner, e.HidePort = true, true
	e.Use(middleware.Recover())
	e.Use(middleware.BodyLimit("1M"))
	e.Use(requestLogger())
	srv.Routes(e)

	go func() {
		slog.Info("listening", "addr", cfg.Listen, "issuer", cfg.Issuer, "keycloak_issuer", cfg.KeycloakIssuer)
		if err := e.Start(cfg.Listen); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server", "err", err)
			os.Exit(1)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = e.Shutdown(shutdown)
}

// requestLogger emits one JSON line per request, including session_id when known.
func requestLogger() echo.MiddlewareFunc {
	return middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogStatus: true, LogURI: true, LogMethod: true, LogLatency: true, LogRemoteIP: true,
		Skipper: func(c echo.Context) bool { return c.Path() == "/healthz" },
		LogValuesFunc: func(c echo.Context, v middleware.RequestLoggerValues) error {
			attrs := []any{
				"method", v.Method, "uri", v.URI, "status", v.Status,
				"latency_ms", v.Latency.Milliseconds(), "remote_ip", v.RemoteIP,
			}
			for _, k := range []string{"client_id", "sub", "session_id", "groups_issued", "oauth_error"} {
				if val := c.Get(k); val != nil && val != "" {
					attrs = append(attrs, k, val)
				}
			}
			slog.Info("request", attrs...)
			return nil
		},
	})
}
