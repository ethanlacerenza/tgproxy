// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

// tgproxy is a proxy for the Telegram Bot API with a call log and a web console.
//
// Software using a bot points at this server instead of https://api.telegram.org.
// Every call is forwarded to Telegram and the response is returned unchanged.
// The proxy receives updates (incoming messages) and hands them to the software
// through getUpdates or its webhook, exactly as Telegram would.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "3.0.0"

//go:embed ui docs/site
var assets embed.FS

type App struct {
	cfg        Config
	ctx        context.Context
	client     *http.Client // to Telegram
	hookClient *http.Client // to machine-software webhooks (SSRF-guarded)
	vault      *Vault
	hub        *Hub
	chats      *ChatStore
	calls      *CallLog
	reg        *Registry
	users      *UserStore
	sessions   *SessionStore
	started    time.Time

	proxyLimit   *Limiter
	botLimit     *Limiter
	adminLimit   *Limiter
	authLimit    *Limiter
	pendingLimit *Limiter
	badTokens    *Penalty
	bodyMem      *ByteSemaphore
}

// loadDotEnv reads KEY=VALUE pairs from a .env file without overriding
// variables already set in the environment.
func loadDotEnv(p string) bool {
	b, err := os.ReadFile(filepath.Clean(p)) // .env next to the binary or in the working dir
	if err != nil {
		return false
	}
	if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "WARNING: %s is readable by other users (chmod 600 %s)\n", p, p)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return true
}

func main() {
	args := os.Args[1:]
	envFile := ".env"
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-env" && i+1 < len(args):
			envFile = args[i+1]
			i++
		case strings.HasPrefix(a, "-env="):
			envFile = strings.TrimPrefix(a, "-env=")
		default:
			rest = append(rest, a)
		}
	}
	if !loadDotEnv(envFile) && envFile == ".env" {
		if exe, err := os.Executable(); err == nil {
			loadDotEnv(filepath.Join(filepath.Dir(exe), ".env"))
		}
	}
	cmd := "serve"
	if len(rest) > 0 {
		cmd, rest = rest[0], rest[1:]
	}
	os.Exit(runCommand(cmd, rest))
}

// newApp loads configuration, keys and stores. Used by the service and the CLI.
func newApp(ctx context.Context, server bool) (*App, error) {
	cfg, warns, err := loadConfig()
	if server {
		setupLogging(cfg.LogLevel, cfg.LogFormat, os.Stdout)
		for _, w := range warns {
			slog.Warn("configuration warning", "detail", w)
		}
	} else {
		setupLogging("error", "text", os.Stderr)
	}
	// CLI commands work without TLS settings: they only need the key
	if err != nil && (server || (cfg.production() && cfg.MasterKey == nil)) {
		return nil, fmt.Errorf("invalid configuration:\n  - %w", err)
	}
	for _, d := range []string{cfg.DataDir, filepath.Join(cfg.DataDir, "log"), filepath.Join(cfg.DataDir, "queue")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("cannot create %s: %w", d, err)
		}
	}
	if st, err := os.Stat(cfg.DataDir); err == nil && st.Mode().Perm()&0o077 != 0 {
		slog.Warn("data directory is accessible to other system users", "dir", cfg.DataDir, "fix", "chmod 700")
	}
	key := cfg.MasterKey
	if key == nil {
		var err error
		if key, err = devMasterKey(cfg.DataDir); err != nil {
			return nil, err
		}
		slog.Warn("development: master key generated in DATA_DIR/.master.key. In production use MASTER_KEY_FILE outside the data directory.")
	}
	v, err := newVault(key)
	if err != nil {
		return nil, err
	}
	if err := v.loadKeyring(filepath.Join(cfg.DataDir, "keyring.json")); err != nil {
		return nil, fmt.Errorf("%w (is this the master key that created this data?)", err)
	}
	a := &App{cfg: cfg, ctx: ctx, vault: v, hub: newHub(), started: time.Now()}
	a.client = newTelegramClient()
	a.hookClient = a.newWebhookClient()
	a.users = newUserStore(filepath.Join(cfg.DataDir, "users.json"), v, &a.cfg)
	a.sessions = newSessionStore(filepath.Join(cfg.DataDir, "sessions.json"), cfg.SessionIdle, cfg.SessionMax)
	a.chats = newChatStore(filepath.Join(cfg.DataDir, "chats.json"))
	a.calls = newCallLog(a, filepath.Join(cfg.DataDir, "log"), cfg.MemoryCalls)
	a.reg = newRegistry(a, filepath.Join(cfg.DataDir, "bots.json"))
	a.proxyLimit = newLimiter(cfg.RateProxyRPS, cfg.RateProxyBurst)
	a.botLimit = newLimiter(cfg.RateBotRPS, cfg.RateBotBurst)
	a.adminLimit = newLimiter(cfg.RateAdminRPS, cfg.RateAdminBurst)
	a.authLimit = newLimiter(cfg.RateAuthPerMin/60, cfg.RateAuthBurst)
	a.pendingLimit = newLimiter(1.0/60, 5)
	a.badTokens = newPenalty(10*time.Minute, 30, 15*time.Minute)
	a.bodyMem = &ByteSemaphore{max: cfg.MaxInflightBody}
	if err := a.users.load(); err != nil {
		return nil, err
	}
	return a, nil
}

func serve() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a, err := newApp(ctx, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tgproxy:", err)
		return 2
	}
	cfg := a.cfg
	lk, err := lockFile(filepath.Join(cfg.DataDir, ".lock"), false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tgproxy: another instance is already using", cfg.DataDir)
		return 2
	}
	defer lk.Unlock()

	a.sessions.load()
	a.chats.load()
	a.calls.load()
	go a.chats.saveLoop(ctx)
	go a.sessions.saveLoop(ctx)
	go a.calls.purgeLoop(ctx, cfg.RetentionDays)
	for _, l := range []*Limiter{a.proxyLimit, a.botLimit, a.adminLimit, a.authLimit, a.pendingLimit} {
		go l.cleanupLoop(ctx)
	}
	go a.badTokens.cleanupLoop(ctx)
	if err := a.reg.load(ctx); err != nil {
		slog.Error("cannot load bots", "err", err)
		fmt.Fprintln(os.Stderr, "tgproxy:", err)
		return 2
	}
	if a.users.count() == 0 {
		slog.Warn("no users yet: create the first administrator with 'tgproxy user add <name>'")
	}

	var servers []*http.Server
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	mk := func(addr, plane string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           a.base(plane, h),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    32 << 10,
			TLSConfig:         tlsCfg,
			ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
			BaseContext:       func(net.Listener) context.Context { return ctx },
		}
	}
	if cfg.AdminListen == "" {
		servers = append(servers, mk(cfg.Listen, "all", a.routes(true, true)))
	} else {
		servers = append(servers, mk(cfg.Listen, "proxy", a.routes(true, false)), mk(cfg.AdminListen, "admin", a.routes(false, true)))
	}
	errCh := make(chan error, len(servers))
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func(s *http.Server) {
			defer wg.Done()
			var err error
			if cfg.TLSCertFile != "" {
				err = s.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
			} else {
				err = s.ListenAndServe()
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s: %w", s.Addr, err)
			}
		}(s)
	}
	slog.Info("tgproxy started", "version", version, "env", cfg.Env, "listen", cfg.Listen, "admin_listen", cfg.AdminListen,
		"tls", cfg.TLSCertFile != "", "trusted_proxies", len(cfg.TrustedProxies), "mode", cfg.UpdateMode, "telegram", cfg.TelegramAPI)

	code := 0
	select {
	case <-ctx.Done():
	case err := <-errCh:
		slog.Error("server stopped", "err", err)
		code = 1
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	wg.Wait()
	a.reg.stopAll()
	a.chats.save()
	a.sessions.save()
	a.calls.close()
	slog.Info("tgproxy stopped")
	return code
}

func (a *App) adminOnSameListener() bool { return a.cfg.AdminListen == "" }

// static serves embedded files with the console CSP.
func (a *App) static(sub string) http.Handler {
	f, err := fs.Sub(assets, sub)
	if err != nil {
		panic(err)
	}
	fsrv := http.FileServerFS(f)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", cspUI)
		w.Header().Set("Cache-Control", "no-cache")
		fsrv.ServeHTTP(w, r)
	})
}

func (a *App) routes(proxy, admin bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	if admin {
		mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusFound) })
		mux.Handle("GET /ui/", http.StripPrefix("/ui/", a.static("ui")))
		mux.HandleFunc("GET /docs", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/docs/", http.StatusFound) })
		mux.Handle("GET /docs/", http.StripPrefix("/docs/", a.static("docs/site")))

		pre := []string{stageMFA}
		enr := []string{stageEnroll}
		mux.HandleFunc("GET /api/auth/session", a.apiAuthSession)
		mux.HandleFunc("POST /api/auth/login", a.apiLogin)
		mux.HandleFunc("POST /api/auth/logout", a.apiLogout)
		mux.HandleFunc("POST /api/auth/mfa", a.admin(allowPreAuthOK, pre, a.apiMFA))
		mux.HandleFunc("GET /api/auth/mfa/setup", a.admin(allowPreAuthOK, enr, a.apiMFASetup))
		mux.HandleFunc("POST /api/auth/mfa/enroll", a.admin(allowPreAuthOK, enr, a.apiMFAEnroll))

		mux.HandleFunc("GET /api/account", a.admin(allowPassword, fullOnly, a.apiAccount))
		mux.HandleFunc("POST /api/account/password", a.admin(allowPassword, fullOnly, a.apiChangePassword))
		mux.HandleFunc("POST /api/account/password-check", a.admin(allowPassword, fullOnly, a.apiPasswordCheck))
		mux.HandleFunc("POST /api/account/recovery-codes", a.authed(a.apiRecoveryCodes))
		mux.HandleFunc("GET /api/account/sessions", a.authed(a.apiSessions))
		mux.HandleFunc("DELETE /api/account/sessions/{sid}", a.authed(a.apiRevokeSession))
		mux.HandleFunc("POST /api/account/sessions/revoke-others", a.authed(a.apiRevokeOthers))

		mux.HandleFunc("GET /api/bots", a.authed(a.apiBots))
		mux.HandleFunc("POST /api/bots", a.authed(a.apiAddBot))
		mux.HandleFunc("PUT /api/bots/{id}/token", a.authed(a.apiBotToken))
		mux.HandleFunc("DELETE /api/bots/{id}", a.authed(a.apiDeleteBot))
		mux.HandleFunc("GET /api/pending-bots", a.authed(a.apiPending))
		mux.HandleFunc("POST /api/pending-bots/{id}/approve", a.authed(a.apiApprove))
		mux.HandleFunc("DELETE /api/pending-bots/{id}", a.authed(a.apiDismiss))
		mux.HandleFunc("GET /api/bots/{id}/overview", a.authed(a.apiOverview))
		mux.HandleFunc("GET /api/bots/{id}/chats", a.authed(a.apiChats))
		mux.HandleFunc("GET /api/bots/{id}/calls", a.authed(a.apiCalls))
		mux.HandleFunc("POST /api/bots/{id}/chats/{chat}/send", a.authed(a.apiSend))
		mux.HandleFunc("PUT /api/bots/{id}/chats/{chat}/allowed", a.authed(a.apiAllowed))
		mux.HandleFunc("GET /api/calls/{id}", a.authed(a.apiCall))
		mux.HandleFunc("GET /api/stream", a.authed(a.apiStream))
		mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
			noStore(w)
			apiError(w, 404, "Not found")
		})
	}
	if proxy {
		mux.HandleFunc("POST /tg-webhook/{id}", a.handleTelegramWebhook)
		// everything else: /bot<TOKEN>/<method> and /file/bot<TOKEN>/<path>
		mux.HandleFunc("/", a.handleTelegramRoutes)
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/ui/", http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})
	}
	return mux
}
