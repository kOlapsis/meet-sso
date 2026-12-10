// Command meet-sso signs Jitsi Meet hosts in with an OpenID Connect provider and hands them a Jitsi token.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type config struct {
	Issuer, ClientID, ClientSecret string
	PublicURL, JitsiURL            string
	AppID, AppSecret, Audience     string
	Subject                        string
	TTL                            time.Duration
	Listen                         string
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		Issuer:       strings.TrimSuffix(getenv("OIDC_ISSUER"), "/"),
		ClientID:     getenv("OIDC_CLIENT_ID"),
		ClientSecret: getenv("OIDC_CLIENT_SECRET"),
		PublicURL:    strings.TrimSuffix(getenv("PUBLIC_URL"), "/"),
		JitsiURL:     strings.TrimSuffix(getenv("JITSI_URL"), "/"),
		AppID:        getenv("JWT_APP_ID"),
		AppSecret:    getenv("JWT_APP_SECRET"),
		Audience:     or(getenv("JWT_AUDIENCE"), "jitsi"),
		Subject:      or(getenv("JWT_SUBJECT"), "meet.jitsi"),
		Listen:       or(getenv("LISTEN"), ":8080"),
	}
	for name, v := range map[string]string{
		"OIDC_ISSUER": c.Issuer, "OIDC_CLIENT_ID": c.ClientID, "OIDC_CLIENT_SECRET": c.ClientSecret,
		"PUBLIC_URL": c.PublicURL, "JITSI_URL": c.JitsiURL, "JWT_APP_ID": c.AppID, "JWT_APP_SECRET": c.AppSecret,
	} {
		if v == "" {
			return c, fmt.Errorf("%s is required", name)
		}
	}
	for name, v := range map[string]string{"OIDC_ISSUER": c.Issuer, "PUBLIC_URL": c.PublicURL, "JITSI_URL": c.JitsiURL} {
		if u, err := url.Parse(v); err != nil || u.Scheme != "https" || u.Host == "" {
			return c, fmt.Errorf("%s must be an https URL", name)
		}
	}
	ttl, err := time.ParseDuration(or(getenv("JWT_TTL"), "12h"))
	if err != nil || ttl <= 0 || ttl > 24*time.Hour {
		return c, errors.New("JWT_TTL must be a duration between 1s and 24h")
	}
	c.TTL = ttl
	return c, nil
}

func or(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(os.Getenv("LISTEN")))
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Error("configuration", "error", err)
		os.Exit(2)
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: newServer(cfg, log, http.DefaultClient).routes(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Info("listening", "addr", cfg.Listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serving", "error", err)
		os.Exit(1)
	}
	<-done
}

func healthcheck(listen string) int {
	_, port, err := net.SplitHostPort(or(listen, ":8080"))
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
