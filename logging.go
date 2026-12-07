// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// tokenRe matches a Telegram bot token wherever it appears (URLs, error messages...).
var tokenRe = regexp.MustCompile(`(\d{3,20}):[A-Za-z0-9_-]{20,}`)

// redact masks tokens and URL credentials. It is applied to everything that is logged.
func redact(s string) string {
	if s == "" {
		return s
	}
	s = tokenRe.ReplaceAllString(s, "$1:[REDACTED]")
	if strings.Contains(s, "@") && strings.Contains(s, "://") {
		s = userinfoRe.ReplaceAllString(s, "$1[REDACTED]@")
	}
	return s
}

var userinfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)

// redactURL strips user:password from a URL before it is stored or displayed.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return redact(raw)
	}
	u.User = url.User("[REDACTED]")
	return redact(u.String())
}

func setupLogging(level, format string, w io.Writer) {
	var lv slog.Level
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lv, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		switch a.Value.Kind() {
		case slog.KindString:
			a.Value = slog.StringValue(redact(a.Value.String()))
		case slog.KindAny:
			if err, ok := a.Value.Any().(error); ok {
				a.Value = slog.StringValue(redact(err.Error()))
			} else if s, ok := a.Value.Any().(fmt.Stringer); ok {
				a.Value = slog.StringValue(redact(s.String()))
			}
		}
		return a
	}}
	var h slog.Handler
	if format == "text" {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}
	slog.SetDefault(slog.New(h))
	// the standard log package (used by net/http for its errors) is redacted as well
	log.SetFlags(0)
	log.SetOutput(redactWriter{w: os.Stderr})
}

type redactWriter struct{ w io.Writer }

func (r redactWriter) Write(p []byte) (int, error) {
	_, err := r.w.Write([]byte(redact(string(p))))
	return len(p), err
}

// Security events share one shape so they are easy to filter and forward to a SIEM.
func secEvent(ctx context.Context, event string, attrs ...any) {
	args := append([]any{"event", event, "category", "security"}, attrs...)
	if rid := requestID(ctx); rid != "" {
		args = append(args, "request_id", rid)
	}
	slog.Log(ctx, slog.LevelInfo, "security event", args...)
}

func secWarn(ctx context.Context, event string, attrs ...any) {
	args := append([]any{"event", event, "category", "security"}, attrs...)
	if rid := requestID(ctx); rid != "" {
		args = append(args, "request_id", rid)
	}
	slog.Log(ctx, slog.LevelWarn, "security event", args...)
}
