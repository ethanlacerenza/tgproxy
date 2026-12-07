// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Call is one call-log entry: an API call, an update received from Telegram,
// a delivery to the software, or a blocked update.
//
// Kind:
//
//	out     software -> proxy -> Telegram (forwarded)
//	local   software -> proxy (getUpdates/setWebhook... handled by the proxy)
//	update  Telegram -> proxy (incoming message, queued)
//	deliver proxy -> software (updates delivered via getUpdates or webhook)
//	blocked Telegram -> proxy, dropped: chat not authorized
//	ui      web console -> Telegram
type Call struct {
	ID          int64           `json:"id"`
	BotID       int64           `json:"bot_id"`
	TS          float64         `json:"ts"`
	Kind        string          `json:"kind"`
	Method      string          `json:"method"`
	ChatID      *int64          `json:"chat_id"`
	ChatTitle   string          `json:"chat_title,omitempty"`
	UpdateID    *int64          `json:"update_id,omitempty"`
	Source      string          `json:"source,omitempty"`
	Status      int             `json:"status"`
	OK          bool            `json:"ok"`
	DurationMS  int64           `json:"duration_ms"`
	Summary     string          `json:"summary"`
	Actor       string          `json:"actor,omitempty"`
	Error       string          `json:"error,omitempty"`
	DeliveredAt float64         `json:"delivered_at,omitempty"`
	Request     json.RawMessage `json:"request,omitempty"`
	Response    json.RawMessage `json:"response,omitempty"`
}

// ---------------------------------------------------------------- data stored in the call log

// Keys whose values are never stored in the call log or shown in the UI.
var secretParamKeys = map[string]bool{"secret_token": true, "token": true, "password": true}

func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return redact(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if secretParamKeys[strings.ToLower(k)] {
				out[k] = "[REDACTED]"
			} else {
				out[k] = redactValue(x)
			}
		}
		return out
	case Params:
		return redactValue(map[string]any(t))
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redactValue(x)
		}
		return out
	default:
		return v
	}
}

// storeParams stores a call's parameters without secrets. With
// LOG_STORE_BODIES=false it stores no contents at all (summary only).
func (a *App) storeParams(p Params) json.RawMessage {
	if !a.cfg.StoreBodies {
		return nil
	}
	return storeVal(redactValue(p))
}

func (a *App) storeAny(v any) json.RawMessage {
	if !a.cfg.StoreBodies {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return a.storeRaw(b)
}

func (a *App) storeRaw(b []byte) json.RawMessage {
	if !a.cfg.StoreBodies || len(b) == 0 {
		return nil
	}
	if bytes.Contains(b, []byte("secret_token")) {
		var v any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if dec.Decode(&v) == nil {
			if nb, err := json.Marshal(redactValue(v)); err == nil {
				b = nb
			}
		}
	}
	return storeRaw([]byte(redact(string(b))))
}

// ---------------------------------------------------------------- live stream

type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func newHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) sub() chan []byte {
	ch := make(chan []byte, 512)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) unsub(ch chan []byte) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *Hub) publish(event string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	msg := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", event, b))
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- msg:
		default: // client too slow: drop the event
		}
	}
}

// ---------------------------------------------------------------- chat

type Chat struct {
	BotID    int64   `json:"bot_id"`
	ChatID   int64   `json:"chat_id"`
	Title    string  `json:"title,omitempty"`
	Type     string  `json:"type,omitempty"`
	Username string  `json:"username,omitempty"`
	LastTS   float64 `json:"last_ts"`
}

type ChatStore struct {
	mu    sync.RWMutex
	m     map[[2]int64]*Chat
	dirty bool
	path  string
}

func newChatStore(p string) *ChatStore { return &ChatStore{m: map[[2]int64]*Chat{}, path: p} }

func (s *ChatStore) load() {
	var list []*Chat
	if err := readJSONFile(s.path, &list); err != nil {
		return
	}
	for _, c := range list {
		s.m[[2]int64{c.BotID, c.ChatID}] = c
	}
}

func (s *ChatStore) save() {
	s.mu.Lock()
	list := make([]*Chat, 0, len(s.m))
	for _, c := range s.m {
		cc := *c
		list = append(list, &cc)
	}
	s.dirty = false
	s.mu.Unlock()
	if err := writeJSONFile(s.path, list); err != nil {
		slog.Error("saving chats", "err", err)
	}
}

func (s *ChatStore) saveLoop(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.RLock()
			d := s.dirty
			s.mu.RUnlock()
			if d {
				s.save()
			}
		}
	}
}

func (s *ChatStore) upsert(botID int64, c *tgChat, ts float64) {
	if c == nil || c.ID == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [2]int64{botID, c.ID}
	ch := s.m[k]
	if ch == nil {
		ch = &Chat{BotID: botID, ChatID: c.ID}
		s.m[k] = ch
	}
	ch.Title, ch.Type, ch.Username = chatName(c), c.Type, c.Username
	if ts > ch.LastTS {
		ch.LastTS = ts
	}
	s.dirty = true
}

func (s *ChatStore) touch(botID, chatID int64, ts float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [2]int64{botID, chatID}
	ch := s.m[k]
	if ch == nil {
		ch = &Chat{BotID: botID, ChatID: chatID}
		s.m[k] = ch
	}
	if ts > ch.LastTS {
		ch.LastTS = ts
		s.dirty = true
	}
}

func (s *ChatStore) title(botID, chatID int64) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if c := s.m[[2]int64{botID, chatID}]; c != nil {
		return c.Title
	}
	return ""
}

func (s *ChatStore) list(botID int64) []Chat {
	s.mu.RLock()
	out := []Chat{}
	for _, c := range s.m {
		if c.BotID == botID {
			out = append(out, *c)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].LastTS > out[j].LastTS })
	return out
}

// ---------------------------------------------------------------- call log

type logRecord struct {
	Call      *Call         `json:"call,omitempty"`
	Delivered *deliveredRec `json:"delivered,omitempty"`
}

type deliveredRec struct {
	BotID     int64   `json:"bot_id"`
	UpdateIDs []int64 `json:"update_ids"`
	TS        float64 `json:"ts"`
}

// CallLog keeps the latest N entries in memory (for fast searches) and writes
// everything to daily JSONL files in data/log/.
type CallLog struct {
	app      *App
	mu       sync.RWMutex
	calls    []*Call
	byID     map[int64]*Call
	byUpdate map[[2]int64]*Call
	nextID   int64
	max      int

	dir     string
	fmu     sync.Mutex
	file    *os.File
	fileDay string
}

func newCallLog(app *App, dir string, max int) *CallLog {
	return &CallLog{app: app, dir: dir, max: max, nextID: 1,
		byID: map[int64]*Call{}, byUpdate: map[[2]int64]*Call{}}
}

func (l *CallLog) index(c *Call) {
	l.calls = append(l.calls, c)
	l.byID[c.ID] = c
	if c.Kind == "update" && c.UpdateID != nil {
		l.byUpdate[[2]int64{c.BotID, *c.UpdateID}] = c
	}
	if c.ID >= l.nextID {
		l.nextID = c.ID + 1
	}
	if len(l.calls) > l.max+l.max/10 {
		drop := len(l.calls) - l.max
		for _, old := range l.calls[:drop] {
			delete(l.byID, old.ID)
			if old.Kind == "update" && old.UpdateID != nil {
				delete(l.byUpdate, [2]int64{old.BotID, *old.UpdateID})
			}
		}
		l.calls = append([]*Call(nil), l.calls[drop:]...)
	}
}

func (l *CallLog) load() {
	files, _ := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	sort.Strings(files)
	if len(files) > 7 {
		files = files[len(files)-7:] // load only the last week into memory
	}
	n := 0
	for _, f := range files {
		fh, err := os.Open(filepath.Clean(f)) // f comes from Glob inside the log dir
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		for sc.Scan() {
			var rec logRecord
			if json.Unmarshal(sc.Bytes(), &rec) != nil {
				continue
			}
			if rec.Call != nil {
				l.index(rec.Call)
				n++
			} else if d := rec.Delivered; d != nil {
				for _, id := range d.UpdateIDs {
					if c := l.byUpdate[[2]int64{d.BotID, id}]; c != nil {
						c.DeliveredAt = d.TS
					}
				}
			}
		}
		fh.Close()
	}
	if n > 0 {
		slog.Info("call log: recent entries loaded", "rows", min(n, len(l.calls)))
	}
}

func (l *CallLog) write(rec logRecord) {
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	l.fmu.Lock()
	defer l.fmu.Unlock()
	day := time.Now().Format("2006-01-02")
	if l.file == nil || day != l.fileDay {
		if l.file != nil {
			l.file.Close()
		}
		p := filepath.Clean(filepath.Join(l.dir, day+".jsonl"))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			slog.Error("call log: opening file", "err", err)
			l.file = nil
			return
		}
		l.file, l.fileDay = f, day
	}
	_, _ = l.file.Write(append(b, '\n'))
}

func (l *CallLog) close() {
	l.fmu.Lock()
	defer l.fmu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}

func (l *CallLog) purgeLoop(ctx context.Context, days int) {
	if days <= 0 {
		return
	}
	for {
		cut := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
		files, _ := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
		for _, f := range files {
			if strings.TrimSuffix(filepath.Base(f), ".jsonl") < cut {
				_ = os.Remove(f)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

// light returns the entry without request/response (for lists and the stream).
func (l *CallLog) light(c *Call) Call {
	out := *c
	out.Request, out.Response = nil, nil
	if out.ChatID != nil {
		out.ChatTitle = l.app.chats.title(out.BotID, *out.ChatID)
	}
	return out
}

func (l *CallLog) add(c *Call) {
	if c.TS == 0 {
		c.TS = nowF()
	}
	l.mu.Lock()
	c.ID = l.nextID
	l.index(c)
	lc := l.light(c)
	l.mu.Unlock()
	if c.ChatID != nil {
		l.app.chats.touch(c.BotID, *c.ChatID, c.TS)
	}
	l.write(logRecord{Call: c})
	l.app.hub.publish("call", lc)
}

// markDelivered marks updates as delivered to the software and returns only
// those that were not delivered already.
func (l *CallLog) markDelivered(botID int64, ids []int64, ts float64) (newly []int64, chat *int64) {
	chats := map[int64]bool{}
	anyNil := false
	l.mu.Lock()
	for _, id := range ids {
		c := l.byUpdate[[2]int64{botID, id}]
		if c == nil || c.DeliveredAt != 0 {
			continue
		}
		c.DeliveredAt = ts
		newly = append(newly, id)
		if c.ChatID == nil {
			anyNil = true
		} else {
			chats[*c.ChatID] = true
		}
	}
	l.mu.Unlock()
	if !anyNil && len(chats) == 1 {
		for k := range chats {
			v := k
			chat = &v
		}
	}
	if len(newly) > 0 {
		rec := &deliveredRec{BotID: botID, UpdateIDs: newly, TS: ts}
		l.write(logRecord{Delivered: rec})
		l.app.hub.publish("delivered", rec)
	}
	return newly, chat
}

func (l *CallLog) get(id int64) *Call {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if c := l.byID[id]; c != nil {
		cc := *c
		if cc.ChatID != nil {
			cc.ChatTitle = l.app.chats.title(cc.BotID, *cc.ChatID)
		}
		return &cc
	}
	return nil
}

type CallFilter struct {
	BotID    int64
	ChatID   *int64
	Method   string
	Kind     string
	Q        string
	BeforeID int64
	Limit    int
	Timeline bool
}

func kindMatch(group string, c *Call) bool {
	switch group {
	case "":
		return true
	case "machine":
		return c.Kind == "out" || c.Kind == "local"
	case "telegram":
		return c.Kind == "update"
	case "errors":
		return !c.OK
	default:
		return c.Kind == group
	}
}

func (l *CallLog) query(f CallFilter) []Call {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := strings.ToLower(strings.TrimSpace(f.Q))
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := []Call{}
	for i := len(l.calls) - 1; i >= 0 && len(out) < f.Limit; i-- {
		c := l.calls[i]
		if c.BotID != f.BotID || (f.BeforeID > 0 && c.ID >= f.BeforeID) {
			continue
		}
		if f.Timeline && c.Kind == "deliver" {
			continue
		}
		if f.ChatID != nil && (c.ChatID == nil || *c.ChatID != *f.ChatID) {
			continue
		}
		if f.Method != "" && !strings.EqualFold(c.Method, f.Method) {
			continue
		}
		if !kindMatch(f.Kind, c) {
			continue
		}
		lc := l.light(c)
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{lc.Summary, lc.Method, lc.Actor, lc.Error, lc.ChatTitle, lc.Source}, " "))
			if lc.ChatID != nil {
				hay += " " + strconv.FormatInt(*lc.ChatID, 10)
			}
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, lc)
	}
	return out
}

type chatLast struct {
	Summary string
	Kind    string
	OK      bool
}

func (l *CallLog) lastPerChat(botID int64) map[int64]chatLast {
	l.mu.RLock()
	defer l.mu.RUnlock()
	m := map[int64]chatLast{}
	for i := len(l.calls) - 1; i >= 0; i-- {
		c := l.calls[i]
		if c.BotID != botID || c.ChatID == nil || c.Kind == "deliver" {
			continue
		}
		if _, ok := m[*c.ChatID]; !ok {
			m[*c.ChatID] = chatLast{c.Summary, c.Kind, c.OK}
		}
	}
	return m
}

type hourBucket struct {
	T        int64 `json:"t"`
	Machine  int   `json:"machine"`
	Telegram int   `json:"telegram"`
	Errors   int   `json:"errors"`
}

type stats struct {
	Machine  int   `json:"machine"`
	Telegram int   `json:"telegram"`
	Deliver  int   `json:"deliver"`
	Blocked  int   `json:"blocked"`
	UI       int   `json:"ui"`
	Errors   int   `json:"errors"`
	AvgMS    int64 `json:"avg_ms"`
	Total24h int   `json:"total"`
}

func (l *CallLog) overview(botID int64) (stats, []hourBucket, []Call, []string) {
	now := time.Now().Unix()
	start := (now/3600 - 23) * 3600
	hours := make([]hourBucket, 24)
	for i := range hours {
		hours[i].T = start + int64(i)*3600
	}
	var st stats
	var sumMS, nMS int64
	methods := map[string]bool{}
	errs := []Call{}
	l.mu.RLock()
	for i := len(l.calls) - 1; i >= 0; i-- {
		c := l.calls[i]
		if c.BotID != botID {
			continue
		}
		methods[c.Method] = true
		if !c.OK && len(errs) < 8 {
			errs = append(errs, l.light(c))
		}
		if int64(c.TS) < start {
			continue
		}
		st.Total24h++
		h := (int64(c.TS) - start) / 3600
		if h < 0 || h > 23 {
			continue
		}
		switch c.Kind {
		case "out", "local":
			st.Machine++
			hours[h].Machine++
		case "update":
			st.Telegram++
			hours[h].Telegram++
		case "blocked":
			st.Blocked++
			hours[h].Telegram++
		case "deliver":
			st.Deliver++
		case "ui":
			st.UI++
		}
		if !c.OK {
			st.Errors++
			hours[h].Errors++
		}
		if c.Kind == "out" || c.Kind == "ui" {
			sumMS += c.DurationMS
			nMS++
		}
	}
	l.mu.RUnlock()
	if nMS > 0 {
		st.AvgMS = sumMS / nMS
	}
	ms := make([]string, 0, len(methods))
	for m := range methods {
		ms = append(ms, m)
	}
	sort.Slice(ms, func(i, j int) bool { return strings.ToLower(ms[i]) < strings.ToLower(ms[j]) })
	return st, hours, errs, ms
}
