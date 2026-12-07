// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BotState is what gets stored in data/bots.json.
type BotState struct {
	ID             int64    `json:"id"`
	Token          string   `json:"-"`                   // in memory only
	TokenEnc       string   `json:"token_enc,omitempty"` // on disk: AES-256-GCM
	LegacyToken    string   `json:"token,omitempty"`     // 2.x files, migrated at startup
	Username       string   `json:"username,omitempty"`
	FirstName      string   `json:"first_name,omitempty"`
	WebhookURL     string   `json:"webhook_url,omitempty"`
	WebhookSecret  string   `json:"-"`
	WebhookSecEnc  string   `json:"webhook_secret_enc,omitempty"`
	HookSecret     string   `json:"-"` // random secret for Telegram's webhook calls to the proxy
	HookSecretEnc  string   `json:"hook_secret_enc,omitempty"`
	AllowedUpdates []string `json:"allowed_updates"` // nil = never set
	MaxConnections int      `json:"max_connections,omitempty"`
	LastUpdateID   *int64   `json:"last_update_id,omitempty"`
	AllowedChats   []int64  `json:"allowed_chats"`
	// user-given names for authorized chat_ids ("Luca shift A", "Maintenance group"...)
	ChatLabels map[string]string `json:"chat_labels,omitempty"`
}

type QItem struct {
	ID int64           `json:"id"`
	At int64           `json:"at"`
	U  json.RawMessage `json:"u"`
}

type Bot struct {
	app        *App
	mu         sync.Mutex
	st         BotState
	hookSecret string
	queue      []QItem
	newCh      chan struct{}
	polls      chan struct{} // software getUpdates calls in flight (4 max)

	receiving   bool
	hookCleared bool
	recvCancel  context.CancelFunc
	pushCancel  context.CancelFunc

	lastMachineTS float64
	lastMachineIP string
	lastTgOK      float64
	lastTgErr     string
	lastTgErrTS   float64
	hookErrDate   int64
	hookErrMsg    string
	pushFailing   bool
}

func newBot(app *App, st BotState) *Bot {
	if st.HookSecret == "" {
		st.HookSecret = randToken(32)
	}
	b := &Bot{app: app, st: st, hookSecret: st.HookSecret, newCh: make(chan struct{}), polls: make(chan struct{}, 4)}
	if b.st.MaxConnections == 0 {
		b.st.MaxConnections = 40
	}
	seen := map[int64]bool{}
	for _, id := range b.st.AllowedChats {
		seen[id] = true
	}
	for _, id := range app.cfg.AllowedChatIDs {
		if !seen[id] {
			b.st.AllowedChats = append(b.st.AllowedChats, id)
		}
	}
	return b
}

func (b *Bot) ID() int64 { return b.st.ID }

func (b *Bot) acquirePoll() bool {
	select {
	case b.polls <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *Bot) releasePoll() { <-b.polls }

func (b *Bot) state() BotState {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.st
	s.AllowedChats = append([]int64(nil), b.st.AllowedChats...)
	if s.AllowedChats == nil {
		s.AllowedChats = []int64{}
	}
	s.ChatLabels = map[string]string{}
	for k, v := range b.st.ChatLabels {
		s.ChatLabels[k] = v
	}
	return s
}

func (b *Bot) token() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.st.Token
}

func (b *Bot) queuePath() string {
	return filepath.Join(b.app.cfg.DataDir, "queue", strconv.FormatInt(b.st.ID, 10)+".json")
}

func (b *Bot) loadQueue() {
	var q []QItem
	if readJSONFile(b.queuePath(), &q) == nil {
		b.queue = q
	}
}

// saveQueueLocked must be called with b.mu held.
func (b *Bot) saveQueueLocked() {
	q := b.queue
	if q == nil {
		q = []QItem{}
	}
	if err := writeJSONFile(b.queuePath(), q); err != nil {
		slog.Error("saving queue", "bot_id", b.st.ID, "err", err)
	}
}

func (b *Bot) signalLocked() {
	close(b.newCh)
	b.newCh = make(chan struct{})
}

func (b *Bot) seenMachine(ip string) {
	b.mu.Lock()
	b.lastMachineTS, b.lastMachineIP = nowF(), ip
	b.mu.Unlock()
}

func (b *Bot) tgOKNow() {
	b.mu.Lock()
	b.lastTgOK = nowF()
	b.mu.Unlock()
}

func (b *Bot) tgFail(msg string) {
	b.mu.Lock()
	b.lastTgErr, b.lastTgErrTS = msg, nowF()
	b.mu.Unlock()
}

// isAllowed: with CHAT_FILTER_DEFAULT=closed (the default) a bot with no
// authorized chats delivers nothing to the machine.
func (b *Bot) isAllowed(chatID *int64) bool {
	if len(b.st.AllowedChats) == 0 {
		return b.app.cfg.ChatFilterOpen
	}
	if chatID == nil {
		return false
	}
	for _, id := range b.st.AllowedChats {
		if id == *chatID {
			return true
		}
	}
	return false
}

// setChatAllowed authorizes or revokes a chat_id. label == nil keeps the current name.
func (b *Bot) setChatAllowed(chatID int64, allowed bool, label *string) []int64 {
	b.mu.Lock()
	out := []int64{}
	for _, id := range b.st.AllowedChats {
		if id != chatID {
			out = append(out, id)
		}
	}
	if allowed {
		out = append(out, chatID)
	}
	b.st.AllowedChats = out
	key := strconv.FormatInt(chatID, 10)
	if label != nil {
		if b.st.ChatLabels == nil {
			b.st.ChatLabels = map[string]string{}
		}
		if l := strings.TrimSpace(*label); l != "" {
			b.st.ChatLabels[key] = l
		} else {
			delete(b.st.ChatLabels, key)
		}
	}
	b.mu.Unlock()
	b.app.reg.save()
	return out
}

func (b *Bot) chatLabel(chatID int64) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.st.ChatLabels[strconv.FormatInt(chatID, 10)]
}

func maskToken(t string) string {
	head, tail, _ := strings.Cut(t, ":")
	if len(tail) <= 4 {
		return head + ":••••"
	}
	return head + ":••••••" + tail[len(tail)-4:]
}

// ---------------------------------------------------------------- start / stop

func (b *Bot) start() {
	b.mu.Lock()
	b.receiving = true
	b.mu.Unlock()
	if b.app.cfg.UpdateMode == "webhook" {
		go b.setUpstreamWebhook()
	} else {
		b.restartPoll()
	}
	b.restartPush()
}

func (b *Bot) stop() {
	b.mu.Lock()
	b.receiving = false
	if b.recvCancel != nil {
		b.recvCancel()
		b.recvCancel = nil
	}
	if b.pushCancel != nil {
		b.pushCancel()
		b.pushCancel = nil
	}
	b.mu.Unlock()
}

func (b *Bot) restartPoll() {
	b.mu.Lock()
	if b.recvCancel != nil {
		b.recvCancel()
	}
	ctx, cancel := context.WithCancel(b.app.ctx)
	b.recvCancel = cancel
	b.mu.Unlock()
	go b.pollLoop(ctx)
}

func (b *Bot) restartPush() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pushCancel != nil {
		b.pushCancel()
		b.pushCancel = nil
	}
	if b.st.WebhookURL != "" && b.receiving {
		ctx, cancel := context.WithCancel(b.app.ctx)
		b.pushCancel = cancel
		go b.pushLoop(ctx)
	}
}

func (b *Bot) setAllowedUpdates(list []string) {
	b.mu.Lock()
	if sameList(list, b.st.AllowedUpdates) {
		b.mu.Unlock()
		return
	}
	b.st.AllowedUpdates = list
	recv := b.receiving
	b.mu.Unlock()
	b.app.reg.save()
	if recv {
		if b.app.cfg.UpdateMode == "webhook" {
			go b.setUpstreamWebhook()
		} else {
			b.restartPoll()
		}
	}
}

// ---------------------------------------------------------------- calls to Telegram

func (a *App) tgCall(ctx context.Context, token, method string, params any) (tgResp, []byte, error) {
	var resp tgResp
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(params)
	if err != nil {
		return resp, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.TelegramAPI+"/bot"+token+"/"+method, bytes.NewReader(body)) // fixed TELEGRAM_API base; token and method validated by regex
	if err != nil {
		return resp, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := a.client.Do(req) // fixed TELEGRAM_API base; token and method validated by regex
	if err != nil {
		return resp, nil, err
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return resp, raw, err
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return resp, raw, fmt.Errorf("invalid response from Telegram (HTTP %d)", r.StatusCode)
	}
	return resp, raw, nil
}

func shortErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// ---------------------------------------------------------------- receiving from Telegram

func (b *Bot) setUpstreamWebhook() {
	st := b.state()
	params := map[string]any{
		"url":          b.app.cfg.PublicURL + "/tg-webhook/" + strconv.FormatInt(st.ID, 10),
		"secret_token": b.hookSecret,
	}
	if st.AllowedUpdates != nil {
		params["allowed_updates"] = st.AllowedUpdates
	}
	ctx, cancel := context.WithTimeout(b.app.ctx, 30*time.Second)
	defer cancel()
	resp, _, err := b.app.tgCall(ctx, st.Token, "setWebhook", params)
	switch {
	case err != nil:
		b.tgFail("setWebhook: " + shortErr(err))
		slog.Warn("setWebhook on Telegram failed", "bot_id", st.ID, "err", shortErr(err))
	case !resp.OK:
		b.tgFail("setWebhook: " + resp.Description)
		slog.Warn("setWebhook on Telegram failed", "bot_id", st.ID, "description", resp.Description)
	default:
		b.tgOKNow()
		slog.Info("Telegram is sending updates to the proxy", "bot_id", st.ID, "username", st.Username, "url", params["url"])
	}
}

func (b *Bot) pollLoop(ctx context.Context) {
	b.mu.Lock()
	cleared := b.hookCleared
	b.mu.Unlock()
	if !cleared {
		if resp, _, err := b.app.tgCall(ctx, b.token(), "deleteWebhook", nil); err == nil && resp.OK {
			b.mu.Lock()
			b.hookCleared = true
			b.mu.Unlock()
		}
	}
	slog.Info("long polling to Telegram started", "bot_id", b.st.ID, "username", b.st.Username)
	backoff := time.Second
	for ctx.Err() == nil {
		b.mu.Lock()
		params := map[string]any{"timeout": b.app.cfg.PollTimeout}
		if b.st.LastUpdateID != nil {
			params["offset"] = *b.st.LastUpdateID + 1
		}
		if b.st.AllowedUpdates != nil {
			params["allowed_updates"] = b.st.AllowedUpdates
		}
		token := b.st.Token
		b.mu.Unlock()

		cctx, cancel := context.WithTimeout(ctx, time.Duration(b.app.cfg.PollTimeout+15)*time.Second)
		resp, _, err := b.app.tgCall(cctx, token, "getUpdates", params)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			b.tgFail("getUpdates: " + shortErr(err))
			slog.Warn("network error talking to Telegram, retrying", "bot_id", b.st.ID, "err", shortErr(err), "retry_in", backoff.String())
			sleepCtx(ctx, backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		if resp.OK {
			backoff = time.Second
			b.tgOKNow()
			var ups []json.RawMessage
			_ = json.Unmarshal(resp.Result, &ups)
			if len(ups) > 0 {
				b.ingest(ups)
			}
			continue
		}
		b.tgFail(fmt.Sprintf("getUpdates: %d %s", resp.ErrorCode, resp.Description))
		switch resp.ErrorCode {
		case 401, 404:
			slog.Error("token invalid or revoked, receiving stopped", "bot_id", b.st.ID, "description", resp.Description)
			b.mu.Lock()
			b.receiving = false
			b.mu.Unlock()
			return
		case 429:
			wait := 5
			if resp.Parameters != nil && resp.Parameters.RetryAfter > 0 {
				wait = resp.Parameters.RetryAfter
			}
			sleepCtx(ctx, time.Duration(wait)*time.Second)
			continue
		case 409:
			slog.Warn("getUpdates conflict", "bot_id", b.st.ID, "description", resp.Description)
			if strings.Contains(strings.ToLower(resp.Description), "webhook") {
				_, _, _ = b.app.tgCall(ctx, token, "deleteWebhook", nil)
			}
		}
		sleepCtx(ctx, backoff)
		backoff = min(backoff*2, time.Minute)
	}
}

// ingest queues the updates received from Telegram and logs them.
func (b *Bot) ingest(ups []json.RawMessage) {
	now := nowF()
	var calls []*Call
	b.mu.Lock()
	prev := b.st.LastUpdateID
	changed := false
	for _, raw := range ups {
		info, ok := parseUpdate(raw)
		if !ok {
			continue
		}
		if prev != nil && info.ID <= *prev {
			continue // already seen (Telegram retried a webhook)
		}
		if b.st.LastUpdateID == nil || info.ID > *b.st.LastUpdateID {
			id := info.ID
			b.st.LastUpdateID = &id
			changed = true
		}
		var chatID *int64
		if info.Chat != nil {
			v := info.Chat.ID
			chatID = &v
			b.app.chats.upsert(b.st.ID, info.Chat, now)
		} else if info.Sender != nil {
			v := info.Sender.ID
			chatID = &v
		}
		uid := info.ID
		c := &Call{BotID: b.st.ID, TS: now, Kind: "update", Method: info.Type, ChatID: chatID, UpdateID: &uid,
			Source: "telegram", Status: 200, OK: true, Summary: info.Summary, Actor: userName(info.Sender),
			Request: b.app.storeRaw(raw)}
		allowed := b.isAllowed(chatID)
		if !allowed {
			c.Kind, c.Error = "blocked", "chat not authorized"
		}
		// log first, then queue, so the delivery always finds its log entry
		b.app.calls.add(c)
		if allowed {
			b.queue = append(b.queue, QItem{ID: info.ID, At: time.Now().Unix(), U: append(json.RawMessage(nil), raw...)})
		}
		calls = append(calls, c)
	}
	if len(calls) > 0 {
		sort.Slice(b.queue, func(i, j int) bool { return b.queue[i].ID < b.queue[j].ID })
		b.saveQueueLocked()
		b.signalLocked()
	}
	b.mu.Unlock()
	if changed {
		b.app.reg.save()
	}
}

// purgeExpired drops queued updates older than 24 hours, as Telegram does.
func (b *Bot) purgeExpired() {
	cut := time.Now().Add(-24 * time.Hour).Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	q := b.queue[:0]
	for _, it := range b.queue {
		if it.At >= cut {
			q = append(q, it)
		}
	}
	if len(q) != len(b.queue) {
		b.queue = q
		b.saveQueueLocked()
	}
}

// ---------------------------------------------------------------- delivery: getUpdates

func (b *Bot) firstLocked(limit int) []QItem {
	n := min(limit, len(b.queue))
	return append([]QItem(nil), b.queue[:n]...)
}

func (b *Bot) localGetUpdates(ctx context.Context, w http.ResponseWriter, p Params, src string) {
	b.mu.Lock()
	hook := b.st.WebhookURL
	b.mu.Unlock()
	if hook != "" {
		body := tgErrBody(409, "Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first")
		writeJSON(w, 409, body)
		b.app.calls.add(&Call{BotID: b.st.ID, Kind: "local", Method: "getUpdates", Source: src, Status: 409,
			Error: "webhook active", Request: b.app.storeParams(p), Response: b.app.storeAny(body)})
		return
	}
	if v, ok := p["allowed_updates"]; ok {
		b.setAllowedUpdates(pList(v))
	}
	limit := 100
	if n, ok := pInt(p["limit"]); ok && n >= 1 && n <= 100 {
		limit = int(n)
	}
	timeout := 0
	if n, ok := pInt(p["timeout"]); ok && n > 0 {
		timeout = min(int(n), b.app.cfg.MaxClientLongPoll)
	}

	b.mu.Lock()
	if off, ok := pInt(p["offset"]); ok {
		before := len(b.queue)
		if off < 0 {
			if keep := int(-off); keep < len(b.queue) {
				b.queue = append([]QItem(nil), b.queue[len(b.queue)-keep:]...)
			}
		} else {
			q := b.queue[:0]
			for _, it := range b.queue {
				if it.ID >= off {
					q = append(q, it)
				}
			}
			b.queue = q
		}
		if len(b.queue) != before {
			b.saveQueueLocked()
		}
	}
	items := b.firstLocked(limit)
	ch := b.newCh
	b.mu.Unlock()

	if len(items) == 0 && timeout > 0 {
		t := time.NewTimer(time.Duration(timeout) * time.Second)
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
		t.Stop()
		b.mu.Lock()
		items = b.firstLocked(limit)
		b.mu.Unlock()
	}

	result := make([]json.RawMessage, len(items))
	ids := make([]int64, len(items))
	for i, it := range items {
		result[i], ids[i] = it.U, it.ID
	}
	writeJSON(w, 200, tgOK(result, ""))
	if len(items) > 0 {
		b.delivered(ids, result, "getUpdates", src)
	}
}

func (b *Bot) delivered(ids []int64, items []json.RawMessage, method, src string) {
	newly, chat := b.app.calls.markDelivered(b.st.ID, ids, nowF())
	if len(newly) == 0 {
		return
	}
	summary := "1 update delivered to the software"
	if len(newly) > 1 {
		summary = fmt.Sprintf("%d updates delivered to the software", len(newly))
	}
	b.app.calls.add(&Call{BotID: b.st.ID, Kind: "deliver", Method: method, ChatID: chat, Source: src,
		Status: 200, OK: true, Summary: summary, Response: b.app.storeAny(items)})
}

// ---------------------------------------------------------------- delivery: software webhook

func (b *Bot) localSetWebhook(p Params) (int, map[string]any, string) {
	u := strings.TrimSpace(pStr(p["url"]))
	if u == "" {
		return b.localDeleteWebhook(p)
	}
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return 400, tgErrBody(400, "Bad Request: bad webhook: An HTTPS URL must be provided for webhook"), "invalid URL"
	}
	if err := b.app.checkWebhookURL(u); err != nil {
		secWarn(context.Background(), "webhook_rejected", "bot_id", b.st.ID, "url", redactURL(u), "reason", err.Error())
		return 400, tgErrBody(400, "Bad Request: bad webhook: "+err.Error()), "webhook rejected: " + redactURL(u)
	}
	secret := pStr(p["secret_token"])
	if len(secret) > 256 {
		return 400, tgErrBody(400, "Bad Request: secret token is too long"), "secret_token too long"
	}
	b.mu.Lock()
	if pBool(p["drop_pending_updates"]) {
		b.queue = nil
		b.saveQueueLocked()
	}
	changed := u != b.st.WebhookURL || secret != b.st.WebhookSecret
	b.st.WebhookURL, b.st.WebhookSecret = u, secret
	if n, ok := pInt(p["max_connections"]); ok && n > 0 {
		b.st.MaxConnections = int(n)
	}
	b.hookErrDate, b.hookErrMsg, b.pushFailing = 0, "", false
	b.mu.Unlock()
	b.app.reg.save()
	if v, ok := p["allowed_updates"]; ok {
		b.setAllowedUpdates(pList(v))
	}
	b.restartPush()
	desc := "Webhook was set"
	if !changed {
		desc = "Webhook is already set"
	}
	return 200, tgOK(true, desc), "software webhook: " + redactURL(u)
}

func (b *Bot) localDeleteWebhook(p Params) (int, map[string]any, string) {
	b.mu.Lock()
	if pBool(p["drop_pending_updates"]) {
		b.queue = nil
		b.saveQueueLocked()
	}
	existed := b.st.WebhookURL != ""
	b.st.WebhookURL, b.st.WebhookSecret = "", ""
	b.hookErrDate, b.hookErrMsg, b.pushFailing = 0, "", false
	b.mu.Unlock()
	b.app.reg.save()
	b.restartPush()
	desc := "Webhook was deleted"
	if !existed {
		desc = "Webhook is already deleted"
	}
	return 200, tgOK(true, desc), "software webhook removed"
}

func (b *Bot) localWebhookInfo() (int, map[string]any, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	info := map[string]any{
		"url":                    b.st.WebhookURL,
		"has_custom_certificate": false,
		"pending_update_count":   len(b.queue),
	}
	if b.st.WebhookURL != "" {
		info["max_connections"] = b.st.MaxConnections
		if b.st.AllowedUpdates != nil {
			info["allowed_updates"] = b.st.AllowedUpdates
		}
		if b.hookErrDate != 0 {
			info["last_error_date"] = b.hookErrDate
			info["last_error_message"] = b.hookErrMsg
		}
	}
	return 200, tgOK(info, ""), "webhook status"
}

func (b *Bot) hookFail(url, msg string) {
	b.mu.Lock()
	b.hookErrDate, b.hookErrMsg = time.Now().Unix(), msg
	first := !b.pushFailing
	b.pushFailing = true
	b.mu.Unlock()
	if first {
		slog.Warn("delivery to the software webhook failed", "bot_id", b.st.ID, "url", redactURL(url), "err", msg)
		b.app.calls.add(&Call{BotID: b.st.ID, Kind: "deliver", Method: "webhook", Source: redactURL(url),
			Status: 0, OK: false, Summary: "delivery to the software webhook failed", Error: msg})
	}
}

func (b *Bot) pushLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		b.mu.Lock()
		hookURL, secret := b.st.WebhookURL, b.st.WebhookSecret
		var item *QItem
		if len(b.queue) > 0 {
			it := b.queue[0]
			item = &it
		}
		ch := b.newCh
		b.mu.Unlock()
		if hookURL == "" {
			return
		}
		if item == nil {
			select {
			case <-ch:
			case <-time.After(30 * time.Second):
			case <-ctx.Done():
				return
			}
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		req, _ := http.NewRequestWithContext(cctx, http.MethodPost, hookURL, bytes.NewReader(item.U)) // URL checked by checkWebhookURL; hookClient dialer blocks private/loopback targets
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
		}
		resp, err := b.app.hookClient.Do(req) // URL checked by checkWebhookURL; hookClient dialer blocks private/loopback targets
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return
			}
			msg := "Connection failed: " + shortErr(err)
			if errors.Is(err, errBlockedDest) {
				msg = "Connection refused: destination not allowed by the proxy"
			}
			b.hookFail(hookURL, msg)
			sleepCtx(ctx, backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		cancel()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			b.hookFail(hookURL, fmt.Sprintf("Wrong response from the webhook: %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
			sleepCtx(ctx, backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		b.mu.Lock()
		if len(b.queue) > 0 && b.queue[0].ID == item.ID {
			b.queue = b.queue[1:]
			b.saveQueueLocked()
		}
		b.pushFailing = false
		b.mu.Unlock()
		b.delivered([]int64{item.ID}, []json.RawMessage{item.U}, "webhook", redactURL(hookURL))
		b.webhookReply(ctx, resp.Header.Get("Content-Type"), body)
	}
}

// webhookReply: as with Telegram, a webhook may answer with a method to execute.
func (b *Bot) webhookReply(ctx context.Context, ctype string, body []byte) {
	if !strings.Contains(ctype, "json") || len(body) == 0 {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var p map[string]any
	if dec.Decode(&p) != nil {
		return
	}
	method, _ := p["method"].(string)
	if method == "" || !methodRe.MatchString(method) {
		return
	}
	delete(p, "method")
	start := time.Now()
	resp, raw, err := b.app.tgCall(ctx, b.token(), method, p)
	status, errStr := 200, ""
	if err != nil {
		status, errStr = 502, shortErr(err)
	} else if !resp.OK {
		status = resp.ErrorCode
	}
	b.app.logOutgoing(b, "out", method, "webhook reply", Params(p), status, raw, "application/json", time.Since(start), errStr)
}

// ---------------------------------------------------------------- bot registry

// pendingBot is an unknown bot that tried to use the proxy. It shows up in
// the console and can be approved with one click.
type pendingBot struct {
	BotID int64   `json:"bot_id"`
	Token string  `json:"-"`
	IP    string  `json:"ip"`
	First float64 `json:"first"`
	Last  float64 `json:"last"`
	Count int     `json:"count"`
}

type Registry struct {
	app     *App
	path    string
	mu      sync.Mutex
	regMu   sync.Mutex
	saveMu  sync.Mutex
	bots    map[int64]*Bot
	byToken map[string]*Bot
	pending map[int64]*pendingBot
}

func newRegistry(app *App, path string) *Registry {
	return &Registry{app: app, path: path, bots: map[int64]*Bot{}, byToken: map[string]*Bot{},
		pending: map[int64]*pendingBot{}}
}

func (r *Registry) get(id int64) *Bot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bots[id]
}

func (r *Registry) list() []*Bot {
	r.mu.Lock()
	out := make([]*Bot, 0, len(r.bots))
	for _, b := range r.bots {
		out = append(out, b)
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].st.ID < out[j].st.ID })
	return out
}

func (r *Registry) save() {
	r.saveMu.Lock()
	defer r.saveMu.Unlock()
	states := map[string]BotState{}
	for _, b := range r.list() {
		s := b.state()
		var err error
		ctx := strconv.FormatInt(s.ID, 10)
		if s.TokenEnc, err = r.app.vault.Seal("bot-token:"+ctx, s.Token); err == nil {
			if s.WebhookSecEnc, err = r.app.vault.Seal("bot-webhook-secret:"+ctx, s.WebhookSecret); err == nil {
				s.HookSecretEnc, err = r.app.vault.Seal("bot-hook-secret:"+ctx, s.HookSecret)
			}
		}
		if err != nil {
			slog.Error("encrypting bot state", "bot_id", s.ID, "err", err)
			return
		}
		s.LegacyToken = ""
		states[ctx] = s
	}
	if err := writeJSONFile(r.path, states); err != nil {
		slog.Error("saving bots", "err", err)
	}
}

// decodeStates reads bots.json and decrypts its secrets. Plain-text 2.x tokens
// are flagged for migration (the file is then rewritten encrypted).
func (r *Registry) decodeStates() (map[string]BotState, bool, error) {
	var states map[string]BotState
	if err := readJSONFile(r.path, &states); err != nil {
		if errors.Is(err, errNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("reading %s: %w", r.path, err)
	}
	migrated := false
	for k, st := range states {
		ctx := strconv.FormatInt(st.ID, 10)
		var err error
		switch {
		case st.TokenEnc != "":
			if st.Token, err = r.app.vault.Open("bot-token:"+ctx, st.TokenEnc); err != nil {
				return nil, false, fmt.Errorf("bot %d: %w", st.ID, err)
			}
		case st.LegacyToken != "":
			st.Token, migrated = st.LegacyToken, true
		}
		if st.WebhookSecret, err = r.app.vault.Open("bot-webhook-secret:"+ctx, st.WebhookSecEnc); err != nil {
			return nil, false, fmt.Errorf("bot %d: %w", st.ID, err)
		}
		if st.HookSecret, err = r.app.vault.Open("bot-hook-secret:"+ctx, st.HookSecretEnc); err != nil {
			return nil, false, fmt.Errorf("bot %d: %w", st.ID, err)
		}
		st.LegacyToken = ""
		states[k] = st
	}
	return states, migrated, nil
}

func (r *Registry) load(ctx context.Context) error {
	states, migrated, err := r.decodeStates()
	if err != nil {
		return err
	}
	for _, st := range states {
		if !validToken(st.Token) {
			slog.Warn("ignoring bot with a malformed token", "bot_id", st.ID)
			continue
		}
		if len(r.app.cfg.AllowedBotIDs) > 0 && !r.app.cfg.AllowedBotIDs[st.ID] {
			continue
		}
		b := newBot(r.app, st)
		b.loadQueue()
		r.mu.Lock()
		r.bots[b.st.ID], r.byToken[b.st.Token] = b, b
		r.mu.Unlock()
		if r.app.cfg.AutoReceive {
			b.start()
		}
	}
	if migrated {
		r.save()
		secEvent(ctx, "bot_tokens_migrated", "detail", "plain-text 2.x tokens encrypted in bots.json")
	}
	for _, t := range r.app.cfg.BotTokens {
		if _, code, desc := r.register(ctx, t); code != 0 {
			id, _ := botIDFromToken(t)
			slog.Warn("BOT_TOKENS: bot not registered", "bot_id", id, "code", code, "description", desc)
		}
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
				for _, b := range r.list() {
					b.purgeExpired()
				}
			}
		}
	}()
	return nil
}

func (r *Registry) stopAll() {
	for _, b := range r.list() {
		b.stop()
	}
	r.save()
}

// resolve finds the bot for the token used in a call. An unknown bot is
// registered only with AUTO_REGISTER=true; otherwise it is listed as pending
// approval.
func (r *Registry) resolve(ctx context.Context, token, ip string) (*Bot, int, string) {
	r.mu.Lock()
	b := r.byToken[token]
	r.mu.Unlock()
	if b != nil {
		return b, 0, ""
	}
	id, ok := botIDFromToken(token)
	if !ok {
		return nil, 404, "Not Found"
	}
	if len(r.app.cfg.AllowedBotIDs) > 0 && !r.app.cfg.AllowedBotIDs[id] {
		return nil, 403, "Forbidden: this bot is not allowed on this proxy"
	}
	if !r.app.cfg.AutoRegister {
		if ok, _ := r.app.pendingLimit.Allow(ip); ok {
			r.notePending(id, token, ip)
		}
		return nil, 403, "Forbidden: bot not configured on this proxy, add it from the web interface"
	}
	return r.register(ctx, token)
}

func (r *Registry) notePending(id int64, token, ip string) {
	now := nowF()
	r.mu.Lock()
	p := r.pending[id]
	isNew := p == nil || p.Token != token
	if isNew {
		if len(r.pending) >= 20 { // cap: no endless list of made-up tokens
			var oldest int64
			for k, v := range r.pending {
				if oldest == 0 || v.Last < r.pending[oldest].Last {
					oldest = k
				}
			}
			delete(r.pending, oldest)
		}
		p = &pendingBot{BotID: id, Token: token, First: now}
		r.pending[id] = p
	}
	notify := isNew || now-p.Last > 30
	p.IP, p.Last = ip, now
	p.Count++
	r.mu.Unlock()
	if isNew {
		secEvent(context.Background(), "unknown_bot", "bot_id", id, "ip", ip, "detail", "unknown bot pending approval")
	}
	if notify {
		r.app.hub.publish("pending", map[string]any{"bot_id": id})
	}
}

func (r *Registry) pendingList() []pendingBot {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []pendingBot{}
	for _, p := range r.pending {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out
}

func (r *Registry) takePending(id int64) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pending[id]
	if p == nil {
		return "", false
	}
	return p.Token, true
}

func (r *Registry) dropPending(id int64) {
	r.mu.Lock()
	delete(r.pending, id)
	r.mu.Unlock()
	r.app.hub.publish("pending", map[string]any{"bot_id": id})
}

// register adds a bot (or replaces its token) after checking it with getMe.
func (r *Registry) register(ctx context.Context, token string) (*Bot, int, string) {
	token = strings.TrimSpace(token)
	id, ok := botIDFromToken(token)
	if !ok {
		return nil, 400, "The token format is wrong (number:code)"
	}
	if len(r.app.cfg.AllowedBotIDs) > 0 && !r.app.cfg.AllowedBotIDs[id] {
		return nil, 403, "This bot is not listed in ALLOWED_BOT_IDS"
	}
	r.regMu.Lock()
	defer r.regMu.Unlock()
	r.mu.Lock()
	b := r.byToken[token]
	r.mu.Unlock()
	if b != nil {
		return b, 0, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, _, err := r.app.tgCall(cctx, token, "getMe", nil)
	if err != nil {
		return nil, 502, "Telegram is unreachable: " + shortErr(err)
	}
	if !resp.OK {
		code := resp.ErrorCode
		if code == 0 {
			code = 401
		}
		return nil, code, resp.Description
	}
	var me tgUser
	_ = json.Unmarshal(resp.Result, &me)

	st := BotState{ID: me.ID}
	r.mu.Lock()
	old := r.bots[me.ID]
	r.mu.Unlock()
	var oldQueue []QItem
	if old != nil { // token regenerated in BotFather: keep settings and queue
		old.stop()
		st = old.state()
		old.mu.Lock()
		oldQueue = old.queue
		old.mu.Unlock()
	}
	st.Token, st.Username, st.FirstName = token, me.Username, me.FirstName
	nb := newBot(r.app, st)
	if old != nil {
		nb.queue = oldQueue
	} else {
		nb.loadQueue()
	}
	r.mu.Lock()
	if old != nil {
		delete(r.byToken, old.st.Token)
	}
	r.bots[me.ID], r.byToken[token] = nb, nb
	delete(r.pending, me.ID)
	r.mu.Unlock()
	r.save()
	nb.tgOKNow()
	slog.Info("bot configured", "bot_id", me.ID, "username", me.Username)
	if r.app.cfg.AutoReceive {
		nb.start()
	}
	r.app.hub.publish("bots", map[string]any{"bot_id": me.ID})
	return nb, 0, ""
}

// remove deletes a bot from the proxy. Its call log stays on disk.
func (r *Registry) remove(id int64) bool {
	r.mu.Lock()
	b := r.bots[id]
	if b != nil {
		delete(r.bots, id)
		delete(r.byToken, b.token())
	}
	r.mu.Unlock()
	if b == nil {
		return false
	}
	b.stop()
	_ = os.Remove(b.queuePath())
	r.save()
	slog.Info("bot removed", "bot_id", id)
	r.app.hub.publish("bots", map[string]any{"bot_id": id})
	return true
}
