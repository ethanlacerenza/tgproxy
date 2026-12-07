// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var localMethods = map[string]bool{
	"getupdates": true, "setwebhook": true, "deletewebhook": true, "getwebhookinfo": true,
}

const maxUpstreamResponse = 64 << 20

func (a *App) handleTelegramRoutes(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/" && a.adminOnSameListener():
		http.Redirect(w, r, "/ui/", http.StatusFound)
	case strings.HasPrefix(p, "/file/bot"):
		a.handleFile(w, r, strings.TrimPrefix(p, "/file/bot"))
	case strings.HasPrefix(p, "/bot"):
		a.handleBotAPI(w, r, strings.TrimPrefix(p, "/bot"))
	default:
		tgErr(w, 404, "Not Found")
	}
}

// guardProxy applies the limits shared by all software calls: IPs banned for
// too many invalid tokens, and the per-IP rate limit.
func (a *App) guardProxy(w http.ResponseWriter, r *http.Request, src string) bool {
	if banned, d := a.badTokens.Banned(src); banned {
		tooMany(w, d, "Too Many Requests: too many invalid tokens from this address")
		return false
	}
	if ok, d := a.proxyLimit.Allow(src); !ok {
		tooMany(w, d, "Too Many Requests: retry later")
		return false
	}
	return true
}

func tooMany(w http.ResponseWriter, d time.Duration, desc string) {
	secs := int(d.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, 429, map[string]any{"ok": false, "error_code": 429, "description": desc,
		"parameters": map[string]any{"retry_after": secs}})
}

// rejectToken counts an invalid token; IPs that try too many are banned for a while.
func (a *App) rejectToken(r *http.Request, src string, id int64) {
	if a.badTokens.Hit(src) {
		secWarn(r.Context(), "proxy_ip_banned", "ip", src, "reason", "too many invalid tokens")
	}
	if id != 0 {
		slog.Debug("token rejected", "ip", src, "bot_id", id)
	}
}

// handleBotAPI serves /bot<TOKEN>/<method> with the same rules and responses as Telegram.
func (a *App) handleBotAPI(w http.ResponseWriter, r *http.Request, rest string) {
	src := a.clientIP(r)
	if !a.guardProxy(w, r, src) {
		return
	}
	token, method, ok := strings.Cut(rest, "/")
	if !ok || !validToken(token) || !methodRe.MatchString(method) {
		// same response as Telegram for invalid paths and tokens; nothing is forwarded
		a.rejectToken(r, src, 0)
		tgErr(w, 404, "Not Found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		tgErr(w, 405, "Method Not Allowed")
		return
	}
	bot, code, desc := a.reg.resolve(r.Context(), token, src)
	if bot == nil {
		// unknown, unauthorized or Telegram-rejected token: never forwarded
		id, _ := botIDFromToken(token)
		a.rejectToken(r, src, id)
		if code == 0 {
			code, desc = 401, "Unauthorized"
		}
		tgErr(w, code, desc)
		return
	}
	if ok, d := a.botLimit.Allow(strconv.FormatInt(bot.ID(), 10)); !ok {
		tooMany(w, d, "Too Many Requests: retry later")
		return
	}
	bot.seenMachine(src)

	// body memory: reserved up front, released when the request ends
	reserve := a.cfg.MaxBodyBytes
	if r.ContentLength >= 0 && r.ContentLength < reserve {
		reserve = r.ContentLength
	}
	if !a.bodyMem.TryAcquire(reserve) {
		w.Header().Set("Retry-After", "5")
		tgErr(w, 503, "Service Unavailable: too many uploads in progress, retry later")
		return
	}
	defer a.bodyMem.Release(reserve)
	// deadline for receiving the body (slow uploads, slowloris), cleared afterwards
	// because getUpdates may wait a long time after reading the request
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, a.cfg.MaxBodyBytes))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			tgErr(w, 413, "Request Entity Too Large")
		} else {
			tgErr(w, 400, "Bad Request: incomplete request body")
		}
		return
	}
	params := parseParams(r, body)

	lm := strings.ToLower(method)
	if a.cfg.AutoReceive && localMethods[lm] {
		if lm == "getupdates" {
			if !bot.acquirePoll() {
				tgErr(w, 409, "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running")
				return
			}
			defer bot.releasePoll()
			bot.localGetUpdates(r.Context(), w, params, src)
			return
		}
		var status int
		var resp map[string]any
		var summary string
		switch lm {
		case "setwebhook":
			status, resp, summary = bot.localSetWebhook(params)
		case "deletewebhook":
			status, resp, summary = bot.localDeleteWebhook(params)
		default:
			status, resp, summary = bot.localWebhookInfo()
		}
		writeJSON(w, status, resp)
		c := &Call{BotID: bot.ID(), Kind: "local", Method: method, Source: src, Status: status,
			OK: status == 200, Summary: summary, Request: a.storeParams(params), Response: a.storeAny(resp)}
		if status != 200 {
			c.Error, _ = resp["description"].(string)
		}
		a.calls.add(c)
		return
	}

	// transparent forwarding: same HTTP method, query, body and content type
	start := time.Now()
	target := a.cfg.TelegramAPI + "/bot" + bot.token() + "/" + method
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	ctx, cancel := context.WithTimeout(r.Context(), a.cfg.UpstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, r.Method, target, bytes.NewReader(body)) // fixed TELEGRAM_API base; token and method validated by regex
	if err != nil {
		tgErr(w, 400, "Bad Request")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := a.client.Do(req) // fixed TELEGRAM_API base; token and method validated by regex
	if err != nil {
		status, msg := 502, "Bad Gateway: Telegram is unreachable"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			status, msg = 504, "Gateway Timeout: Telegram did not answer in time"
		}
		slog.Warn("forwarding to Telegram failed", "bot_id", bot.ID(), "method", method, "err", shortErr(err))
		tgErr(w, status, msg)
		a.logOutgoing(bot, "out", method, src, params, status, nil, "", time.Since(start), shortErr(err))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponse))
	resp.Body.Close()
	if err != nil {
		tgErr(w, 502, "Bad Gateway: incomplete answer from Telegram")
		return
	}
	ctype := resp.Header.Get("Content-Type")
	if ctype != "" {
		w.Header().Set("Content-Type", ctype)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw) // Telegram JSON relayed as-is; nosniff and a strict CSP are set on every response
	a.logOutgoing(bot, "out", method, src, params, resp.StatusCode, raw, ctype, time.Since(start), "")
}

// logOutgoing records a call to Telegram and updates the chats of returned messages.
func (a *App) logOutgoing(b *Bot, kind, method, src string, p Params, status int, raw []byte, ctype string, dur time.Duration, errStr string) {
	now := nowF()
	c := &Call{BotID: b.ID(), TS: now, Kind: kind, Method: method, Source: src, Status: status,
		DurationMS: dur.Milliseconds(), Request: a.storeParams(p), Error: redact(errStr)}
	first := ""
	var resp tgResp
	if len(raw) > 0 && json.Unmarshal(raw, &resp) == nil {
		c.OK = resp.OK
		if !resp.OK && c.Error == "" {
			c.Error = resp.Description
		}
		c.Response = a.storeRaw(raw)
		var msgs []json.RawMessage
		if res := bytes.TrimSpace(resp.Result); len(res) > 0 {
			switch res[0] {
			case '[':
				_ = json.Unmarshal(res, &msgs)
			case '{':
				msgs = []json.RawMessage{res}
			}
		}
		for _, m := range msgs {
			msg, s := messageSummary(m)
			if msg.Chat == nil || msg.MessageID == 0 {
				continue
			}
			a.chats.upsert(b.ID(), msg.Chat, now)
			if c.ChatID == nil {
				id := msg.Chat.ID
				c.ChatID = &id
			}
			if first == "" {
				first = s
			}
		}
	} else if len(raw) > 0 {
		c.OK = status >= 200 && status < 300
		c.Response = a.storeAny(map[string]any{"content_type": ctype, "bytes": len(raw)})
		if !c.OK && c.Error == "" {
			c.Error = http.StatusText(status)
		}
	}
	if c.ChatID == nil {
		if id, ok := pInt(p["chat_id"]); ok {
			c.ChatID = &id
		}
	}
	c.Summary = summarizeParams(method, p)
	if c.Summary == "" {
		c.Summary = first
	}
	if status > 0 && status < 500 {
		b.tgOKNow()
	} else {
		b.tgFail(method + ": " + redact(errStr))
	}
	a.calls.add(c)
}

func (a *App) handleFile(w http.ResponseWriter, r *http.Request, rest string) {
	src := a.clientIP(r)
	if !a.guardProxy(w, r, src) {
		return
	}
	token, filePath, ok := strings.Cut(rest, "/")
	if !ok || !validToken(token) || !validFilePath(filePath) {
		a.rejectToken(r, src, 0)
		tgErr(w, 404, "Not Found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		tgErr(w, 405, "Method Not Allowed")
		return
	}
	id, _ := botIDFromToken(token)
	bot := a.reg.get(id)
	// configured bots only, with the exact token: no relay for other people's tokens
	if bot == nil || subtle.ConstantTimeCompare([]byte(bot.token()), []byte(token)) != 1 {
		a.rejectToken(r, src, id)
		tgErr(w, 401, "Unauthorized")
		return
	}
	if ok, d := a.botLimit.Allow(strconv.FormatInt(id, 10)); !ok {
		tooMany(w, d, "Too Many Requests: retry later")
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), a.cfg.UpstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.TelegramAPI+"/file/bot"+token+"/"+filePath, nil) // fixed base; known token, filePath checked by validFilePath
	if err != nil {
		tgErr(w, 400, "Bad Request")
		return
	}
	resp, err := a.client.Do(req) // fixed TELEGRAM_API base; token and method validated by regex
	if err != nil {
		slog.Warn("file download from Telegram failed", "bot_id", id, "err", shortErr(err))
		tgErr(w, 502, "Bad Gateway: Telegram is unreachable")
		a.calls.add(&Call{BotID: id, Kind: "out", Method: "file", Source: src,
			Status: 502, Summary: filePath, Error: shortErr(err)})
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "Last-Modified", "Etag"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body) // file bytes from Telegram, sent with nosniff and a sandboxing CSP
	ok = resp.StatusCode == 200
	c := &Call{BotID: id, Kind: "out", Method: "file", Source: src,
		Status: resp.StatusCode, OK: ok, DurationMS: time.Since(start).Milliseconds(),
		Summary: "download " + filePath + " (" + strconv.FormatInt(n, 10) + " byte)"}
	if !ok {
		c.Error = http.StatusText(resp.StatusCode)
	}
	a.calls.add(c)
}

// handleTelegramWebhook receives updates from Telegram when UPDATE_MODE=webhook.
func (a *App) handleTelegramWebhook(w http.ResponseWriter, r *http.Request) {
	src := a.clientIP(r)
	if ok, d := a.proxyLimit.Allow(src); !ok {
		tooMany(w, d, "Too Many Requests")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	bot := a.reg.get(id)
	if err != nil || bot == nil {
		http.NotFound(w, r)
		return
	}
	got := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(bot.hookSecret)) != 1 {
		secWarn(r.Context(), "telegram_webhook_bad_secret", "bot_id", id, "ip", src)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil || !json.Valid(body) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	bot.tgOKNow()
	bot.ingest([]json.RawMessage{body})
	writeJSON(w, 200, map[string]any{"ok": true})
}
