// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- JSON / file

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

// Responses in Telegram's own format.
type tgResp struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result,omitempty"`
	ErrorCode   int             `json:"error_code,omitempty"`
	Description string          `json:"description,omitempty"`
	Parameters  *struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters,omitempty"`
}

func tgOK(result any, description string) map[string]any {
	m := map[string]any{"ok": true, "result": result}
	if description != "" {
		m["description"] = description
	}
	return m
}

func tgErrBody(code int, description string) map[string]any {
	return map[string]any{"ok": false, "error_code": code, "description": description}
}

func tgErr(w http.ResponseWriter, code int, description string) {
	writeJSON(w, code, tgErrBody(code, description))
}

var errNotExist = os.ErrNotExist

// writeJSONFile writes atomically and durably: temp file, fsync, rename.
// Mode 0600: only the service user can read state files.
func writeJSONFile(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Clean(p + ".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func readJSONFile(p string, v any) error {
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

const maxStored = 64 << 10

// storeRaw prepares JSON for the call log, truncating it when huge.
func storeRaw(b []byte) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	if !json.Valid(b) {
		n := min(len(b), 2000)
		out, _ := json.Marshal(map[string]any{"_not_json": string(b[:n])})
		return out
	}
	if len(b) > maxStored {
		out, _ := json.Marshal(map[string]any{"_truncated": true, "preview": string(b[:maxStored])})
		return out
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func storeVal(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return storeRaw(b)
}

func nowF() float64 { return float64(time.Now().UnixMilli()) / 1000 }

func sleepCtx(ctx interface{ Done() <-chan struct{} }, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Telegram token format: numeric ID, colon, base64url secret. The secret is
// 35 characters today; a range is accepted to allow for future changes.
var (
	tokenFormatRe = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{30,100}$`)
	methodRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	filePathRe    = regexp.MustCompile(`^[A-Za-z0-9_\-]+(/[A-Za-z0-9_\-.]+)*$`)
)

func validToken(t string) bool { return tokenFormatRe.MatchString(t) }

func botIDFromToken(token string) (int64, bool) {
	if !validToken(token) {
		return 0, false
	}
	head, _, _ := strings.Cut(token, ":")
	id, err := strconv.ParseInt(head, 10, 64)
	return id, err == nil && id > 0
}

func validFilePath(p string) bool {
	return len(p) <= 512 && filePathRe.MatchString(p) && !strings.Contains(p, "..")
}

// ---------------------------------------------------------------- parameters

type Params map[string]any

// parseParams reads parameters as Telegram does: query, form, multipart or JSON.
// Multipart file uploads become {file, size, content_type}.
func parseParams(r *http.Request, body []byte) Params {
	p := Params{}
	for k, vs := range r.URL.Query() {
		if len(vs) > 0 {
			p[k] = vs[0]
		}
	}
	mt, mp, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mt {
	case "application/json":
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) == nil {
			for k, v := range m {
				p[k] = v
			}
		}
	case "application/x-www-form-urlencoded":
		vals, _ := url.ParseQuery(string(body))
		for k, vs := range vals {
			if len(vs) > 0 {
				p[k] = vs[0]
			}
		}
	case "multipart/form-data":
		mr := multipart.NewReader(bytes.NewReader(body), mp["boundary"])
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			name := part.FormName()
			if fn := part.FileName(); fn != "" {
				n, _ := io.Copy(io.Discard, part)
				p[name] = map[string]any{"file": fn, "size": n, "content_type": part.Header.Get("Content-Type")}
			} else {
				b, _ := io.ReadAll(io.LimitReader(part, 1<<20))
				p[name] = string(b)
			}
			part.Close()
		}
	}
	return p
}

func pStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func pInt(v any) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(pStr(v)), 10, 64)
	return n, err == nil
}

func pBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	s := strings.ToLower(strings.TrimSpace(pStr(v)))
	return s == "true" || s == "1" || s == "yes"
}

// pList returns a non-nil list (empty = Telegram's default).
func pList(v any) []string {
	out := []string{}
	if arr, ok := v.([]any); ok {
		for _, x := range arr {
			out = append(out, pStr(x))
		}
		return out
	}
	s := strings.TrimSpace(pStr(v))
	var arr []string
	if json.Unmarshal([]byte(s), &arr) == nil {
		return append(out, arr...)
	}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func sameList(a, b []string) bool {
	if (a == nil) != (b == nil) || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- Telegram objects

type tgChat struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type tgMessage struct {
	MessageID  int64   `json:"message_id"`
	Chat       *tgChat `json:"chat"`
	From       *tgUser `json:"from"`
	SenderChat *tgChat `json:"sender_chat"`
	Text       string  `json:"text"`
	Caption    string  `json:"caption"`
}

func joinName(first, last string) string {
	return strings.TrimSpace(first + " " + last)
}

func chatName(c *tgChat) string {
	if c == nil {
		return ""
	}
	switch {
	case c.Title != "":
		return c.Title
	case joinName(c.FirstName, c.LastName) != "":
		return joinName(c.FirstName, c.LastName)
	case c.Username != "":
		return "@" + c.Username
	}
	return strconv.FormatInt(c.ID, 10)
}

func userName(u *tgUser) string {
	if u == nil {
		return ""
	}
	if n := joinName(u.FirstName, u.LastName); n != "" {
		return n
	}
	if u.Username != "" {
		return "@" + u.Username
	}
	return strconv.FormatInt(u.ID, 10)
}

var mediaKinds = []struct{ key, label string }{
	{"photo", "photo"}, {"video", "video"}, {"document", "document"}, {"audio", "audio"},
	{"voice", "voice"}, {"sticker", "sticker"}, {"animation", "gif"},
	{"video_note", "video note"}, {"location", "location"}, {"venue", "venue"},
	{"contact", "contact"}, {"poll", "poll"}, {"dice", "dice"}, {"invoice", "invoice"},
}

var messageKeys = []string{
	"message", "edited_message", "channel_post", "edited_channel_post",
	"business_message", "edited_business_message",
}

// messageSummary extracts chat, sender and a short text from a Message.
func messageSummary(raw json.RawMessage) (tgMessage, string) {
	var msg tgMessage
	_ = json.Unmarshal(raw, &msg)
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(raw, &keys)
	text := msg.Text
	if text == "" {
		text = msg.Caption
	}
	for _, mk := range mediaKinds {
		if r, ok := keys[mk.key]; ok {
			label := mk.label
			if mk.key == "document" {
				var d struct {
					FileName string `json:"file_name"`
				}
				_ = json.Unmarshal(r, &d)
				if d.FileName != "" {
					label += " " + d.FileName
				}
			}
			return msg, strings.TrimSpace("[" + label + "] " + text)
		}
	}
	if text == "" && msg.MessageID != 0 {
		return msg, "[service message]"
	}
	return msg, text
}

type updateInfo struct {
	ID      int64
	Type    string
	Chat    *tgChat
	Sender  *tgUser
	Summary string
}

func parseUpdate(raw json.RawMessage) (updateInfo, bool) {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return updateInfo{}, false
	}
	var info updateInfo
	if json.Unmarshal(keys["update_id"], &info.ID) != nil {
		return info, false
	}
	for _, k := range messageKeys {
		if r, ok := keys[k]; ok {
			msg, s := messageSummary(r)
			info.Type, info.Chat, info.Sender, info.Summary = k, msg.Chat, msg.From, s
			if info.Sender == nil && msg.SenderChat != nil {
				info.Sender = &tgUser{ID: msg.SenderChat.ID, FirstName: chatName(msg.SenderChat)}
			}
			if strings.HasPrefix(k, "edited") {
				info.Summary = "(edited) " + s
			}
			return info, true
		}
	}
	if r, ok := keys["callback_query"]; ok {
		var cq struct {
			From    *tgUser    `json:"from"`
			Data    string     `json:"data"`
			Message *tgMessage `json:"message"`
		}
		_ = json.Unmarshal(r, &cq)
		info.Type, info.Sender, info.Summary = "callback_query", cq.From, "button: "+cq.Data
		if cq.Message != nil {
			info.Chat = cq.Message.Chat
		}
		return info, true
	}
	if r, ok := keys["inline_query"]; ok {
		var iq struct {
			From  *tgUser `json:"from"`
			Query string  `json:"query"`
		}
		_ = json.Unmarshal(r, &iq)
		info.Type, info.Sender, info.Summary = "inline_query", iq.From, "inline query: "+iq.Query
		return info, true
	}
	for _, k := range []string{"my_chat_member", "chat_member", "chat_join_request", "message_reaction",
		"message_reaction_count", "chat_boost", "removed_chat_boost"} {
		if r, ok := keys[k]; ok {
			var o struct {
				Chat          *tgChat `json:"chat"`
				From          *tgUser `json:"from"`
				User          *tgUser `json:"user"`
				NewChatMember *struct {
					Status string `json:"status"`
				} `json:"new_chat_member"`
			}
			_ = json.Unmarshal(r, &o)
			info.Type, info.Chat, info.Sender = k, o.Chat, o.From
			if info.Sender == nil {
				info.Sender = o.User
			}
			switch k {
			case "my_chat_member":
				if o.NewChatMember != nil {
					info.Summary = "bot status: " + o.NewChatMember.Status
				}
			case "chat_member":
				if o.NewChatMember != nil {
					info.Summary = "member: " + o.NewChatMember.Status
				}
			case "chat_join_request":
				info.Summary = "join request"
			case "message_reaction", "message_reaction_count":
				info.Summary = "message reaction"
			}
			return info, true
		}
	}
	for k := range keys {
		if k != "update_id" {
			info.Type = k
			break
		}
	}
	return info, true
}

var fileParams = []struct{ key, label string }{
	{"photo", "photo"}, {"video", "video"}, {"document", "document"}, {"audio", "audio"},
	{"voice", "voice"}, {"animation", "gif"}, {"sticker", "sticker"}, {"video_note", "video note"},
}

// summarizeParams describes a software call in a few words.
func summarizeParams(method string, p Params) string {
	lm := strings.ToLower(method)
	text := pStr(p["text"])
	if text == "" {
		text = pStr(p["caption"])
	}
	if lm == "sendmediagroup" {
		return strings.TrimSpace("[album] " + text)
	}
	for _, fp := range fileParams {
		v, ok := p[fp.key]
		if !ok {
			continue
		}
		name := ""
		if m, ok := v.(map[string]any); ok {
			name = pStr(m["file"])
		} else if s := pStr(v); strings.HasPrefix(s, "http") {
			name = path.Base(s)
		}
		label := fp.label
		if name != "" {
			label += " " + name
		}
		return strings.TrimSpace("[" + label + "] " + text)
	}
	if text != "" {
		return text
	}
	switch lm {
	case "sendchataction":
		return "action: " + pStr(p["action"])
	case "answercallbackquery":
		return "button answer"
	case "deletemessage":
		return "delete message #" + pStr(p["message_id"])
	case "sendlocation":
		return "location " + pStr(p["latitude"]) + ", " + pStr(p["longitude"])
	case "sendcontact":
		return "contact " + pStr(p["first_name"])
	case "sendpoll":
		return "poll: " + pStr(p["question"])
	case "setmycommands":
		return "set bot commands"
	case "getme":
		return "bot identity"
	case "getchat":
		return "chat info"
	case "getfile":
		return "file request"
	}
	return ""
}
