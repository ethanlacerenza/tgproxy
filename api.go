// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (a *App) botFromPath(w http.ResponseWriter, r *http.Request) *Bot {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if b := a.reg.get(id); err == nil && b != nil {
		return b
	}
	apiError(w, 404, "Bot not found")
	return nil
}

func (a *App) botInfo(b *Bot) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	allowed := []map[string]any{}
	for _, id := range b.st.AllowedChats {
		allowed = append(allowed, map[string]any{"chat_id": id, "title": a.chats.title(b.st.ID, id),
			"label": b.st.ChatLabels[strconv.FormatInt(id, 10)]})
	}
	return map[string]any{
		"id": b.st.ID, "username": b.st.Username, "first_name": b.st.FirstName,
		"token_masked": maskToken(b.st.Token), "receiving": b.receiving, "pending": len(b.queue),
		"client_webhook": redactURL(b.st.WebhookURL), "allowed_chats": allowed, "filter_active": len(allowed) > 0,
		"filter_open_default": a.cfg.ChatFilterOpen,
		"machine":             map[string]any{"last_ts": b.lastMachineTS, "ip": b.lastMachineIP},
		"telegram":            map[string]any{"last_ok": b.lastTgOK, "last_error": b.lastTgErr, "last_error_ts": b.lastTgErrTS},
	}
}

func (a *App) apiBots(w http.ResponseWriter, r *http.Request) {
	out := []map[string]any{}
	for _, b := range a.reg.list() {
		out = append(out, a.botInfo(b))
	}
	writeJSON(w, 200, out)
}

func readToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	var body struct {
		Token string `json:"token"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil || strings.TrimSpace(body.Token) == "" {
		apiError(w, 400, "Paste the bot token (you can get it from @BotFather)")
		return "", false
	}
	return strings.TrimSpace(body.Token), true
}

func (a *App) apiAddBot(w http.ResponseWriter, r *http.Request) {
	token, ok := readToken(w, r)
	if !ok {
		return
	}
	id, _ := botIDFromToken(token)
	existed := a.reg.get(id) != nil
	b, code, desc := a.reg.register(r.Context(), token)
	if b == nil {
		if code == 401 || code == 404 {
			desc = "Telegram does not recognize this token. Check it in @BotFather."
		}
		apiError(w, 400, desc)
		return
	}
	info := a.botInfo(b)
	info["already"] = existed
	_, sess := sessionFrom(r)
	secEvent(r.Context(), "bot_added", "user", sess.User, "bot_id", b.ID())
	writeJSON(w, 200, info)
}

func (a *App) apiBotToken(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	token, ok := readToken(w, r)
	if !ok {
		return
	}
	if id, _ := botIDFromToken(token); id != b.ID() {
		apiError(w, 400, "This token belongs to a different bot. Use \"Add a bot\" to add it.")
		return
	}
	nb, code, desc := a.reg.register(r.Context(), token)
	if nb == nil {
		if code == 401 || code == 404 {
			desc = "Telegram does not recognize this token. Check it in @BotFather."
		}
		apiError(w, 400, desc)
		return
	}
	_, sess := sessionFrom(r)
	secEvent(r.Context(), "bot_token_replaced", "user", sess.User, "bot_id", nb.ID())
	writeJSON(w, 200, a.botInfo(nb))
}

func (a *App) apiDeleteBot(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if !a.reg.remove(id) {
		apiError(w, 404, "Bot not found")
		return
	}
	_, sess := sessionFrom(r)
	secEvent(r.Context(), "bot_removed", "user", sess.User, "bot_id", id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiPending(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.reg.pendingList())
}

func (a *App) apiApprove(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	token, ok := a.reg.takePending(id)
	if !ok {
		apiError(w, 404, "No pending bot with this ID")
		return
	}
	b, code, desc := a.reg.register(r.Context(), token)
	if b == nil {
		if code == 401 || code == 404 {
			a.reg.dropPending(id)
			desc = "Telegram does not recognize the token used by the software. Check it."
		}
		apiError(w, 400, desc)
		return
	}
	_, sess := sessionFrom(r)
	secEvent(r.Context(), "bot_approved", "user", sess.User, "bot_id", b.ID())
	writeJSON(w, 200, a.botInfo(b))
}

func (a *App) apiDismiss(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	a.reg.dropPending(id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiOverview(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	st, hours, errs, methods := a.calls.overview(b.ID())
	b.mu.Lock()
	allowed := []map[string]any{}
	for _, id := range b.st.AllowedChats {
		allowed = append(allowed, map[string]any{"chat_id": id, "title": a.chats.title(b.st.ID, id),
			"label": b.st.ChatLabels[strconv.FormatInt(id, 10)]})
	}
	out := map[string]any{
		"bot":                 map[string]any{"id": b.st.ID, "username": b.st.Username, "first_name": b.st.FirstName},
		"mode":                a.cfg.UpdateMode,
		"auto_receive":        a.cfg.AutoReceive,
		"receiving":           b.receiving,
		"client_webhook":      redactURL(b.st.WebhookURL),
		"webhook_error":       b.hookErrMsg,
		"filter_open_default": a.cfg.ChatFilterOpen,
		"pending":             len(b.queue),
		"machine":             map[string]any{"last_ts": b.lastMachineTS, "ip": b.lastMachineIP},
		"telegram":            map[string]any{"last_ok": b.lastTgOK, "last_error": b.lastTgErr, "last_error_ts": b.lastTgErrTS},
		"filter":              map[string]any{"active": len(b.st.AllowedChats) > 0, "chats": allowed},
		"stats":               st,
		"hourly":              hours,
		"recent_errors":       errs,
		"methods":             methods,
		"proxy":               map[string]any{"version": version, "started": a.started.Unix()},
	}
	b.mu.Unlock()
	writeJSON(w, 200, out)
}

func (a *App) apiChats(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	last := a.calls.lastPerChat(b.ID())
	b.mu.Lock()
	active := len(b.st.AllowedChats) > 0
	allowedSet := map[int64]bool{}
	for _, id := range b.st.AllowedChats {
		allowedSet[id] = true
	}
	labels := map[string]string{}
	for k, v := range b.st.ChatLabels {
		labels[k] = v
	}
	b.mu.Unlock()
	out := []map[string]any{}
	seen := map[int64]bool{}
	for _, c := range a.chats.list(b.ID()) {
		l := last[c.ChatID]
		seen[c.ChatID] = true
		out = append(out, map[string]any{
			"chat_id": c.ChatID, "title": c.Title, "type": c.Type, "username": c.Username,
			"label":   labels[strconv.FormatInt(c.ChatID, 10)],
			"last_ts": c.LastTS, "last_summary": l.Summary, "last_kind": l.Kind, "last_ok": l.OK,
			"allowed": allowedSet[c.ChatID], "blocked": (active || !a.cfg.ChatFilterOpen) && !allowedSet[c.ChatID],
		})
	}
	// chats authorized by hand that have not written yet
	for id := range allowedSet {
		if !seen[id] {
			out = append(out, map[string]any{"chat_id": id, "label": labels[strconv.FormatInt(id, 10)],
				"allowed": true, "never": true})
		}
	}
	writeJSON(w, 200, map[string]any{"filter_active": active, "filter_open_default": a.cfg.ChatFilterOpen, "chats": out})
}

func (a *App) apiCalls(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	q := r.URL.Query()
	if len(q.Get("q")) > 200 || len(q.Get("method")) > 64 || len(q.Get("kind")) > 16 {
		apiError(w, 400, "Filter too long")
		return
	}
	f := CallFilter{BotID: b.ID(), Method: q.Get("method"), Kind: q.Get("kind"), Q: q.Get("q"),
		Timeline: q.Get("timeline") == "1"}
	if id, err := strconv.ParseInt(q.Get("chat_id"), 10, 64); err == nil {
		f.ChatID = &id
	}
	f.BeforeID, _ = strconv.ParseInt(q.Get("before_id"), 10, 64)
	if n, err := strconv.Atoi(q.Get("limit")); err == nil {
		f.Limit = n
	}
	writeJSON(w, 200, a.calls.query(f))
}

func (a *App) apiCall(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	c := a.calls.get(id)
	if c == nil {
		apiError(w, 404, "This entry is no longer in memory. Look for it in the data/log files.")
		return
	}
	writeJSON(w, 200, c)
}

func (a *App) apiSend(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	chatID, err := strconv.ParseInt(r.PathValue("chat"), 10, 64)
	if err != nil {
		apiError(w, 400, "Invalid chat_id")
		return
	}
	var body struct {
		Text      string `json:"text"`
		ParseMode string `json:"parse_mode"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body) != nil || strings.TrimSpace(body.Text) == "" {
		apiError(w, 400, "Type a message to send")
		return
	}
	if len([]rune(body.Text)) > 4096 {
		apiError(w, 400, "Message too long: Telegram accepts up to 4096 characters")
		return
	}
	switch body.ParseMode {
	case "", "HTML", "Markdown", "MarkdownV2":
	default:
		apiError(w, 400, "Invalid parse_mode")
		return
	}
	p := Params{"chat_id": chatID, "text": body.Text}
	if body.ParseMode != "" {
		p["parse_mode"] = body.ParseMode
	}
	start := time.Now()
	resp, raw, err := a.tgCall(r.Context(), b.token(), "sendMessage", map[string]any(p))
	status, errStr := 200, ""
	if err != nil {
		status, errStr = 502, shortErr(err)
		raw, _ = json.Marshal(tgErrBody(502, "Bad Gateway: "+errStr))
	} else if !resp.OK {
		status = resp.ErrorCode
	}
	_, sess := sessionFrom(r)
	a.logOutgoing(b, "ui", "sendMessage", "console: "+sess.User, p, status, raw, "application/json", time.Since(start), errStr)
	secEvent(r.Context(), "console_send_message", "user", sess.User, "bot_id", b.ID(), "chat_id", chatID)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw) // Telegram JSON relayed as-is; nosniff and a strict CSP are set on every response
}

func (a *App) apiAllowed(w http.ResponseWriter, r *http.Request) {
	b := a.botFromPath(w, r)
	if b == nil {
		return
	}
	chatID, err := strconv.ParseInt(r.PathValue("chat"), 10, 64)
	if err != nil {
		apiError(w, 400, "Invalid chat_id")
		return
	}
	var body struct {
		Allowed bool    `json:"allowed"`
		Label   *string `json:"label"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
		apiError(w, 400, "Invalid request body")
		return
	}
	if body.Label != nil && len(*body.Label) > 80 {
		apiError(w, 400, "Name too long (80 characters max)")
		return
	}
	list := b.setChatAllowed(chatID, body.Allowed, body.Label)
	_, sess := sessionFrom(r)
	secEvent(r.Context(), "chat_permission_changed", "user", sess.User, "bot_id", b.ID(), "chat_id", chatID, "allowed", body.Allowed)
	a.hub.publish("filter", map[string]any{"bot_id": b.ID(), "allowed": list})
	writeJSON(w, 200, map[string]any{"ok": true, "filter_active": len(list) > 0, "allowed": list})
}

// apiStream sends live events (Server-Sent Events).
func (a *App) apiStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		apiError(w, 500, "Streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := a.hub.sub()
	defer a.hub.unsub(ch)
	_, _ = w.Write([]byte("retry: 3000\n\nevent: hello\ndata: {}\n\n"))
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	secret, _ := sessionFrom(r)
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			if _, err := w.Write(msg); err != nil { // server-built SSE frames of JSON-encoded data
				return
			}
			fl.Flush()
		case <-ping.C:
			// the session may have expired or been revoked meanwhile: close the stream
			if _, ok := a.sessions.get(secret, false); !ok {
				_, _ = w.Write([]byte("event: logout\ndata: {}\n\n"))
				fl.Flush()
				return
			}
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			fl.Flush()
		}
	}
}
