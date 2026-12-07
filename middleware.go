// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"
)

type ctxKey int

const (
	ctxRequestID ctxKey = iota
	ctxSession
)

func requestID(ctx context.Context) string {
	s, _ := ctx.Value(ctxRequestID).(string)
	return s
}

// statusWriter records status and bytes for the access log while keeping Flush (SSE).
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// redactPath hides the token in /bot<TOKEN>/... and /file/bot<TOKEN>/... paths.
func redactPath(p string) string {
	for _, pre := range []string{"/file/bot", "/bot"} {
		if strings.HasPrefix(p, pre) {
			rest := strings.TrimPrefix(p, pre)
			tok, tail, _ := strings.Cut(rest, "/")
			id, _, _ := strings.Cut(tok, ":")
			if pre == "/file/bot" {
				tail = "…" // the file path can be sensitive too
			}
			return pre + id + ":[REDACTED]/" + tail
		}
	}
	return redact(p)
}

// base wraps every request: request ID, security headers, panic recovery, access log.
func (a *App) base(plane string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := randToken(9)
		ctx := context.WithValue(r.Context(), ctxRequestID, rid)
		r = r.WithContext(ctx)
		sw := &statusWriter{ResponseWriter: w}
		h := sw.Header()
		h.Set("X-Request-Id", rid)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		// default for API and relayed Telegram content; UI/docs handlers replace it with cspUI
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if a.isSecure(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				// the stack trace stays in the server log; the client gets a generic message
				slog.Error("panic while handling request", "request_id", rid, "panic", v, "stack", string(debug.Stack()))
				if sw.status == 0 {
					apiError(sw, 500, "Internal error. Support reference: "+rid)
				}
			}
			lvl := slog.LevelInfo
			if sw.status >= 500 {
				lvl = slog.LevelWarn
			}
			if r.URL.Path == "/healthz" {
				lvl = slog.LevelDebug
			}
			slog.Log(ctx, lvl, "http", "plane", plane, "request_id", rid, "method", r.Method,
				"path", redactPath(r.URL.Path), "status", sw.status, "bytes", sw.bytes,
				"duration_ms", time.Since(start).Milliseconds(), "ip", a.clientIP(r))
		}()
		next.ServeHTTP(sw, r)
	})
}

// clientIP returns the real client IP. X-Forwarded-For is read only when the
// connection comes from a trusted reverse proxy (TRUSTED_PROXIES), right to left.
func (a *App) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil || !a.trusted(remote) {
		return host
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := strings.TrimSpace(hops[i])
		ip, err := netip.ParseAddr(h)
		if err != nil {
			break
		}
		if !a.trusted(ip) {
			return ip.Unmap().String()
		}
	}
	return remote.Unmap().String()
}

func (a *App) trusted(ip netip.Addr) bool {
	return inAny(ip.Unmap(), a.cfg.TrustedProxies)
}

func (a *App) isSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && a.trusted(ip) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

const cspUI = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// sameOrigin rejects state-changing requests coming from another site. It is an
// extra layer on top of the CSRF token and the SameSite=Strict cookie.
func (a *App) sameOrigin(r *http.Request) bool {
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" && sf != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		// modern browsers always send Origin on POST/PUT/DELETE; without it the request
		// is accepted only via Sec-Fetch-Site (checked above) or from a non-browser client
		return true
	}
	if a.cfg.PublicOrigin != "" {
		return strings.EqualFold(origin, a.cfg.PublicOrigin)
	}
	scheme := "http"
	if a.isSecure(r) {
		scheme = "https"
	}
	return strings.EqualFold(origin, scheme+"://"+r.Host)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}
