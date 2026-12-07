// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	tok1 = fakeToken("123456", "TestOnly-1")
	tok2 = fakeToken("654321", "TestOnly-2")
)

// ---------------------------------------------------------------- fake Telegram

type fakeTG struct {
	mu     sync.Mutex
	calls  []fakeCall
	queues map[string][]map[string]any
	uid    int64
	mid    int64
}

type fakeCall struct {
	Token, Method string
	Params        map[string]any
}

var fakeBots = map[string]map[string]any{
	tok1: {"id": 123456, "is_bot": true, "first_name": "Line 2", "username": "line2_bot"},
	tok2: {"id": 654321, "is_bot": true, "first_name": "Press 4", "username": "press4_bot"},
}

func newFakeTG() (*fakeTG, *httptest.Server) {
	f := &fakeTG{queues: map[string][]map[string]any{}, uid: 1000}
	return f, httptest.NewServer(f)
}

func (f *fakeTG) inject(token string, chatID int64, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uid++
	f.mid++
	f.queues[token] = append(f.queues[token], map[string]any{"update_id": f.uid, "message": map[string]any{
		"message_id": f.mid, "date": time.Now().Unix(), "text": text,
		"from": map[string]any{"id": chatID, "is_bot": false, "first_name": "Mike"},
		"chat": map[string]any{"id": chatID, "type": "private", "first_name": "Mike"}}})
}

func (f *fakeTG) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if method == "" || strings.EqualFold(c.Method, method) {
			n++
		}
	}
	return n
}

func (f *fakeTG) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/file/bot") {
		f.mu.Lock()
		f.calls = append(f.calls, fakeCall{Method: "file"})
		f.mu.Unlock()
		w.Write(bytes.Repeat([]byte("F"), 5000))
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/bot")
	token, method, _ := strings.Cut(rest, "/")
	p := map[string]any{}
	for k, v := range r.URL.Query() {
		p[k] = v[0]
	}
	ct := r.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "application/json"):
		_ = json.NewDecoder(r.Body).Decode(&p)
	case strings.HasPrefix(ct, "multipart/"):
		_ = r.ParseMultipartForm(64 << 20)
		for k, v := range r.MultipartForm.Value {
			p[k] = v[0]
		}
		for k, v := range r.MultipartForm.File {
			p[k] = map[string]any{"size": v[0].Size}
		}
	default:
		_ = r.ParseForm()
		for k, v := range r.PostForm {
			p[k] = v[0]
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{Token: token, Method: method, Params: p})
	f.mu.Unlock()
	bot, ok := fakeBots[token]
	if !ok {
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 401, "description": "Unauthorized"})
		return
	}
	ok200 := func(v any) { json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": v}) }
	switch strings.ToLower(method) {
	case "getme":
		ok200(bot)
	case "deletewebhook", "setwebhook":
		ok200(true)
	case "getupdates":
		deadline := time.Now().Add(400 * time.Millisecond)
		for {
			f.mu.Lock()
			q := f.queues[token]
			f.queues[token] = nil
			f.mu.Unlock()
			if len(q) > 0 || time.Now().After(deadline) {
				if q == nil {
					q = []map[string]any{}
				}
				ok200(q)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	case "sendmessage", "sendphoto":
		f.mu.Lock()
		f.mid++
		mid := f.mid
		f.mu.Unlock()
		var chat int64
		fmt.Sscan(fmt.Sprint(p["chat_id"]), &chat)
		msg := map[string]any{"message_id": mid, "date": time.Now().Unix(), "text": p["text"],
			"chat": map[string]any{"id": chat, "type": "private", "first_name": "Mike"}}
		if ph, ok := p["photo"].(map[string]any); ok {
			msg["photo"] = []any{map[string]any{"file_id": "x", "file_size": ph["size"]}}
		}
		ok200(msg)
	default:
		w.WriteHeader(404)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 404, "description": "Not Found: method not found"})
	}
}

// ---------------------------------------------------------------- test app setup

type testEnv struct {
	t   *testing.T
	app *App
	srv *httptest.Server
	tg  *fakeTG
	dir string
}

func startApp(t *testing.T, env map[string]string) *testEnv {
	t.Helper()
	tg, tgSrv := newFakeTG()
	t.Cleanup(tgSrv.Close)
	dir := t.TempDir()
	base := map[string]string{
		"TGPROXY_ENV": "development", "DATA_DIR": dir, "TELEGRAM_API_BASE": tgSrv.URL, "POLL_TIMEOUT": "1",
		"MASTER_KEY": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), "LOG_LEVEL": "error",
		"RATE_AUTH_PER_MINUTE": "600", "RATE_AUTH_BURST": "100", "ENROLL_WINDOW_HOURS": "72",
	}
	for k, v := range env {
		base[k] = v
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a, err := newApp(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.reg.load(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.base("all", a.routes(true, true)))
	t.Cleanup(func() { cancel(); srv.Close(); a.reg.stopAll() })
	return &testEnv{t: t, app: a, srv: srv, tg: tg, dir: dir}
}

type uiClient struct {
	t    *testing.T
	base string
	c    *http.Client
	csrf string
}

func (e *testEnv) client() *uiClient {
	jar, _ := cookiejar.New(nil)
	return &uiClient{t: e.t, base: e.srv.URL, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (u *uiClient) do(method, path string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, u.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if u.csrf != "" {
		req.Header.Set("X-CSRF-Token", u.csrf)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := u.c.Do(req)
	if err != nil {
		u.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		var arr []any
		if json.Unmarshal(raw, &arr) == nil {
			m = map[string]any{"_list": arr}
		}
	}
	if c, ok := m["csrf"].(string); ok && c != "" {
		u.csrf = c
	}
	return resp.StatusCode, m, resp.Header
}

func check(t *testing.T, cond bool, format string, a ...any) {
	t.Helper()
	if !cond {
		t.Fatalf(format, a...)
	}
}

// loginFull creates the user if needed, signs in and completes MFA. It returns the TOTP secret.
func (e *testEnv) loginFull(u *uiClient, user, pw string) string {
	t := e.t
	if _, ok := e.app.users.get(user); !ok {
		check(t, e.app.users.add(user, pw, false) == nil, "create user")
	}
	code, m, _ := u.do("POST", "/api/auth/login", map[string]any{"username": user, "password": pw}, nil)
	check(t, code == 200, "login: %d %v", code, m)
	if m["stage"] == stageEnroll {
		code, m, _ = u.do("GET", "/api/auth/mfa/setup", nil, nil)
		check(t, code == 200, "setup: %d %v", code, m)
		secret := strings.ReplaceAll(m["secret"].(string), " ", "")
		code, m, _ = u.do("POST", "/api/auth/mfa/enroll", map[string]any{"code": totpAt(secret, time.Now())}, nil)
		check(t, code == 200 && m["authenticated"] == true, "enroll: %d %v", code, m)
		return secret
	}
	t.Fatal("loginFull used on an already enrolled user")
	return ""
}

// ---------------------------------------------------------------- test

func TestAuthFlow(t *testing.T) {
	e := startApp(t, nil)
	u := e.client()
	const pw = "green-lamppost-orbit-7"

	code, m, _ := u.do("GET", "/api/bots", nil, nil)
	check(t, code == 401, "API without a session: %d", code)
	code, m, _ = u.do("GET", "/api/auth/session", nil, nil)
	check(t, code == 200 && m["setup_required"] == true, "no users: %v", m)

	check(t, e.app.users.add("mike", pw, false) == nil, "add")

	// failures: one generic message, also for unknown users
	_, m1, _ := u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": "wrong-but-long"}, nil)
	_, m2, _ := u.do("POST", "/api/auth/login", map[string]any{"username": "nobody", "password": "wrong-but-long"}, nil)
	check(t, m1["error"] == m2["error"] && m1["error"] == genericLoginError, "user enumeration: %v / %v", m1, m2)

	// lock after 5 consecutive failures (1 already done)
	for i := 0; i < 3; i++ {
		code, _, _ = u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": "still-wrong"}, nil)
		check(t, code == 401, "attempt %d: %d", i, code)
	}
	code, m, _ = u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": "still-wrong"}, nil)
	check(t, code == 429 && m["code"] == "locked", "account not locked: %d %v", code, m)
	code, m, _ = u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": pw}, nil)
	check(t, code == 429, "correct password accepted while locked: %d", code)
	// unknown usernames lock too (no enumeration through lockout)
	for i := 0; i < 4; i++ {
		u.do("POST", "/api/auth/login", map[string]any{"username": "nobody", "password": "x-wrong-123"}, nil)
	}
	code, _, _ = u.do("POST", "/api/auth/login", map[string]any{"username": "nobody", "password": "x-wrong-123"}, nil)
	check(t, code == 429, "unknown username not locked: %d", code)
	check(t, e.app.users.unlock("mike") == nil, "unlock")

	// first sign-in: MFA setup is mandatory
	code, m, hdr := u.do("POST", "/api/auth/login", map[string]any{"username": "Mike", "password": pw}, nil)
	check(t, code == 200 && m["stage"] == stageEnroll, "login: %d %v", code, m)
	ck := hdr.Get("Set-Cookie")
	check(t, strings.Contains(ck, "HttpOnly") && strings.Contains(ck, "SameSite=Strict"), "cookie missing attributes: %s", ck)
	code, _, _ = u.do("GET", "/api/bots", nil, nil)
	check(t, code == 403, "API reachable before MFA: %d", code)
	code, m, _ = u.do("GET", "/api/auth/mfa/setup", nil, nil)
	check(t, code == 200 && strings.HasPrefix(m["qr"].(string), "data:image/svg+xml;base64,") &&
		strings.HasPrefix(m["uri"].(string), "otpauth://totp/tgproxy:mike?"), "setup: %v", m)
	secret := strings.ReplaceAll(m["secret"].(string), " ", "")
	code, m, _ = u.do("POST", "/api/auth/mfa/enroll", map[string]any{"code": "000000"}, nil)
	check(t, code == 401, "wrong code accepted: %d", code)
	enrollCode := totpAt(secret, time.Now())
	code, m, _ = u.do("POST", "/api/auth/mfa/enroll", map[string]any{"code": enrollCode}, nil)
	check(t, code == 200 && m["authenticated"] == true, "enroll: %d %v", code, m)
	codes := m["recovery_codes"].([]any)
	check(t, len(codes) == 10, "recovery codes: %d", len(codes))

	// full access
	code, _, _ = u.do("GET", "/api/bots", nil, nil)
	check(t, code == 200, "API after sign-in: %d", code)
	// CSRF
	saved := u.csrf
	u.csrf = ""
	code, _, _ = u.do("POST", "/api/bots", map[string]any{"token": tok1}, nil)
	check(t, code == 403, "POST without CSRF token: %d", code)
	u.csrf = "wrong"
	code, _, _ = u.do("POST", "/api/bots", map[string]any{"token": tok1}, nil)
	check(t, code == 403, "POST with wrong CSRF token: %d", code)
	u.csrf = saved
	code, _, _ = u.do("POST", "/api/bots", map[string]any{"token": tok1}, map[string]string{"Origin": "https://evil.example"})
	check(t, code == 403, "POST from another origin: %d", code)
	code, _, _ = u.do("POST", "/api/bots", map[string]any{"token": tok1}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	check(t, code == 403, "cross-site POST: %d", code)

	// sign-out: the session is gone even with the old cookie
	oldCookies := u.c.Jar.Cookies(mustURL(e.srv.URL))
	code, _, _ = u.do("POST", "/api/auth/logout", nil, nil)
	check(t, code == 200, "logout: %d", code)
	replay := e.client()
	replay.c.Jar.SetCookies(mustURL(e.srv.URL), oldCookies)
	code, _, _ = replay.do("GET", "/api/bots", nil, nil)
	check(t, code == 401, "cookie reused after sign-out: %d", code)

	// second sign-in: TOTP, no reuse of the same code
	code, m, _ = u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": pw}, nil)
	check(t, code == 200 && m["stage"] == stageMFA, "sign-in 2: %v", m)
	code, m, _ = u.do("POST", "/api/auth/mfa", map[string]any{"code": enrollCode}, nil)
	check(t, code == 401, "code already used at enrollment accepted: %d %v", code, m)
	// recovery code: valid once only
	rc := codes[0].(string)
	code, m, _ = u.do("POST", "/api/auth/mfa", map[string]any{"recovery_code": strings.ToLower(rc)}, nil)
	check(t, code == 200 && m["recovery_left"].(float64) == 9, "recovery code: %d %v", code, m)
	u.do("POST", "/api/auth/logout", nil, nil)
	u.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": pw}, nil)
	code, _, _ = u.do("POST", "/api/auth/mfa", map[string]any{"recovery_code": rc}, nil)
	check(t, code == 401, "recovery code reused: %d", code)

	// CLI revocation (MFA reset): the open session stops working
	v := e.client()
	code, m, _ = v.do("POST", "/api/auth/login", map[string]any{"username": "mike", "password": pw}, nil)
	check(t, code == 200, "sign-in 3")
	code, _, _ = v.do("POST", "/api/auth/mfa", map[string]any{"recovery_code": codes[1].(string)}, nil)
	check(t, code == 200, "sign-in with recovery code: %d", code)
	check(t, e.app.users.resetMFA("mike") == nil, "reset")
	code, _, _ = v.do("GET", "/api/bots", nil, nil)
	check(t, code == 401, "session still valid after MFA reset: %d", code)
}

func TestPasswordChangeAndSessions(t *testing.T) {
	e := startApp(t, nil)
	a, b := e.client(), e.client()
	const pw = "green-lamppost-orbit-7"
	e.loginFull(a, "anna", pw)
	// second session with a recovery code
	_, _, _ = a.do("GET", "/api/account", nil, nil)
	codes, _ := e.app.users.regenerateRecovery("anna")
	b.do("POST", "/api/auth/login", map[string]any{"username": "anna", "password": pw}, nil)
	code, _, _ := b.do("POST", "/api/auth/mfa", map[string]any{"recovery_code": codes[0]}, nil)
	check(t, code == 200, "second session")
	code, m, _ := a.do("GET", "/api/account/sessions", nil, nil)
	check(t, code == 200 && len(m["_list"].([]any)) == 2, "session list: %v", m)

	code, m, _ = a.do("POST", "/api/account/password", map[string]any{"current": "wrong-123456", "new": "a new very long phrase 9"}, nil)
	check(t, code == 401, "password change with wrong current password: %d", code)
	code, m, _ = a.do("POST", "/api/account/password", map[string]any{"current": pw, "new": "too-short"}, nil)
	check(t, code == 400 && m["code"] == "policy", "weak password accepted: %v", m)
	code, m, _ = a.do("POST", "/api/account/password", map[string]any{"current": pw, "new": "a new very long phrase 9"}, nil)
	check(t, code == 200 && m["other_sessions_closed"].(float64) == 1, "password change: %d %v", code, m)
	code, _, _ = b.do("GET", "/api/bots", nil, nil)
	check(t, code == 401, "other session still valid after password change: %d", code)
	code, _, _ = a.do("GET", "/api/bots", nil, nil)
	check(t, code == 200, "current session must stay open: %d", code)
}

func TestMustChangePassword(t *testing.T) {
	e := startApp(t, nil)
	u := e.client()
	check(t, e.app.users.add("luca", "Tmp-Pass-Generated-42x", true) == nil, "add")
	e.loginFull(u, "luca", "Tmp-Pass-Generated-42x")
	code, m, _ := u.do("GET", "/api/bots", nil, nil)
	check(t, code == 403 && m["code"] == "must_change_password", "API before mandatory password change: %d %v", code, m)
	code, _, _ = u.do("POST", "/api/account/password", map[string]any{"current": "Tmp-Pass-Generated-42x", "new": "my own long phrase 77"}, nil)
	check(t, code == 200, "password change: %d", code)
	code, _, _ = u.do("GET", "/api/bots", nil, nil)
	check(t, code == 200, "API after the change: %d", code)
}

func TestEnrollWindowExpired(t *testing.T) {
	e := startApp(t, nil)
	check(t, e.app.users.add("old", "green-lamppost-orbit-7", false) == nil, "add")
	_ = e.app.users.update("old", func(u *User) error { u.EnrollBy = nowF() - 1; return nil })
	code, m, _ := e.client().do("POST", "/api/auth/login", map[string]any{"username": "old", "password": "green-lamppost-orbit-7"}, nil)
	check(t, code == 403 && m["code"] == "enroll_expired", "expired MFA setup window ignored: %d %v", code, m)
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

func postJSON(t *testing.T, u string, v any) (int, map[string]any) {
	b, _ := json.Marshal(v)
	resp, err := http.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestProxyHardening(t *testing.T) {
	e := startApp(t, map[string]string{"WEBHOOK_ALLOW_LOOPBACK": "true"})
	ui := e.client()
	e.loginFull(ui, "admin", "green-lamppost-orbit-7")
	P := e.srv.URL

	// malformed token: never forwarded to Telegram
	before := e.tg.count("")
	code, _ := postJSON(t, P+"/botabc/getMe", map[string]any{})
	check(t, code == 404, "malformed token: %d", code)
	code, _ = postJSON(t, P+"/bot123:short/getMe", map[string]any{})
	check(t, code == 404, "short token: %d", code)
	// valid but unconfigured token: rejected, pending approval, not forwarded
	code, m := postJSON(t, P+"/bot"+tok1+"/sendMessage", map[string]any{"chat_id": 42, "text": "x"})
	check(t, code == 403 && strings.Contains(m["description"].(string), "not configured"), "unconfigured bot: %d %v", code, m)
	resp, _ := http.Get(P + "/file/bot" + tok2 + "/photos/a.jpg")
	check(t, resp.StatusCode == 401, "file of an unconfigured bot: %d", resp.StatusCode)
	check(t, e.tg.count("") == before, "requests forwarded for unauthorized tokens: %d", e.tg.count("")-before)

	// approval from the console
	code, m, _ = ui.do("GET", "/api/pending-bots", nil, nil)
	pend := m["_list"].([]any)
	check(t, len(pend) == 1 && pend[0].(map[string]any)["token"] == nil, "pending: %v", pend)
	code, m, _ = ui.do("POST", "/api/pending-bots/123456/approve", nil, nil)
	check(t, code == 200 && m["username"] == "line2_bot" && !strings.Contains(fmt.Sprint(m), "AAHdq"), "approve: %d %v", code, m)

	// token encrypted on disk
	raw, _ := os.ReadFile(filepath.Join(e.dir, "bots.json"))
	check(t, !strings.Contains(string(raw), "AAHdqTcv") && strings.Contains(string(raw), "token_enc"), "plain-text token on disk: %s", raw)

	// forwarding: JSON, form, GET, multipart, file
	code, m = postJSON(t, P+"/bot"+tok1+"/sendMessage", map[string]any{"chat_id": 42, "text": "hello!"})
	check(t, code == 200 && m["ok"] == true, "sendMessage: %d %v", code, m)
	resp, _ = http.PostForm(P+"/bot"+tok1+"/sendMessage", url.Values{"chat_id": {"42"}, "text": {"form"}})
	check(t, resp.StatusCode == 200, "form: %d", resp.StatusCode)
	var mb bytes.Buffer
	mw := multipart.NewWriter(&mb)
	mw.WriteField("chat_id", "42")
	fw, _ := mw.CreateFormFile("photo", "chart.png")
	fw.Write(bytes.Repeat([]byte("P"), 23456))
	mw.Close()
	resp, _ = http.Post(P+"/bot"+tok1+"/sendPhoto", mw.FormDataContentType(), &mb)
	var pm map[string]any
	json.NewDecoder(resp.Body).Decode(&pm)
	check(t, resp.StatusCode == 200 && fmt.Sprint(pm["result"].(map[string]any)["photo"]) != "", "multipart: %v", pm)
	resp, _ = http.Get(P + "/file/bot" + tok1 + "/photos/file_1.jpg")
	body, _ := io.ReadAll(resp.Body)
	check(t, resp.StatusCode == 200 && len(body) == 5000, "file: %d %d", resp.StatusCode, len(body))
	resp, _ = http.Get(P + "/file/bot" + tok1 + "/../../etc/passwd")
	check(t, resp.StatusCode == 404 || resp.StatusCode == 301, "path traversal: %d", resp.StatusCode)

	// chat filter closed by default: with no authorized chats nothing reaches the machine
	e.tg.inject(tok1, 42, "/status")
	time.Sleep(900 * time.Millisecond)
	code, m = postJSON(t, P+"/bot"+tok1+"/getUpdates", map[string]any{"timeout": 0})
	check(t, code == 200 && len(m["result"].([]any)) == 0, "update delivered with no authorized chats: %v", m)
	code, m, _ = ui.do("GET", "/api/bots/123456/calls?kind=blocked", nil, nil)
	check(t, len(m["_list"].([]any)) == 1, "blocked update not logged: %v", m)
	ui.do("PUT", "/api/bots/123456/chats/42/allowed", map[string]any{"allowed": true, "label": "Mike"}, nil)
	e.tg.inject(tok1, 42, "/report")
	e.tg.inject(tok1, 99, "/shutdown")
	var got []string
	for i := 0; i < 20 && len(got) == 0; i++ {
		_, m = postJSON(t, P+"/bot"+tok1+"/getUpdates", map[string]any{"timeout": 1})
		for _, x := range m["result"].([]any) {
			got = append(got, x.(map[string]any)["message"].(map[string]any)["text"].(string))
		}
	}
	check(t, len(got) == 1 && got[0] == "/report", "chat filter: %v", got)

	// SSRF: webhook to cloud metadata rejected
	code, m = postJSON(t, P+"/bot"+tok1+"/setWebhook", map[string]any{"url": "http://169.254.169.254/latest/meta-data"})
	check(t, code == 400 && strings.Contains(m["description"].(string), "bad webhook"), "SSRF: %d %v", code, m)
	// allowed webhook: secret_token never stored in clear text
	code, _ = postJSON(t, P+"/bot"+tok1+"/setWebhook", map[string]any{"url": "http://127.0.0.1:1/hook", "secret_token": "supersecret-xyz"})
	check(t, code == 200, "setWebhook: %d", code)
	code, m, _ = ui.do("GET", "/api/bots/123456/calls?method=setWebhook", nil, nil)
	for _, c := range m["_list"].([]any) {
		_, full, _ := ui.do("GET", fmt.Sprintf("/api/calls/%v", c.(map[string]any)["id"]), nil, nil)
		check(t, !strings.Contains(fmt.Sprint(full), "supersecret"), "secret_token in the call log: %v", full)
	}
	logs, _ := filepath.Glob(filepath.Join(e.dir, "log", "*.jsonl"))
	for _, f := range logs {
		b, _ := os.ReadFile(f)
		check(t, !bytes.Contains(b, []byte("supersecret")) && !bytes.Contains(b, []byte("AAHdqTcv")), "secrets in log file %s", f)
	}
	postJSON(t, P+"/bot"+tok1+"/deleteWebhook", map[string]any{})

	// security headers and CSP on the console
	resp, _ = http.Get(P + "/ui/")
	h := resp.Header
	check(t, h.Get("X-Content-Type-Options") == "nosniff" && h.Get("X-Frame-Options") == "DENY" &&
		strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") &&
		!strings.Contains(h.Get("Content-Security-Policy"), "unsafe-inline"), "header: %v", h)
	resp, _ = http.Get(P + "/healthz")
	b, _ := io.ReadAll(resp.Body)
	check(t, !strings.Contains(string(b), "version") && !strings.Contains(string(b), "bots"), "healthz leaks details: %s", b)
}

func TestProxyRateLimitAndBan(t *testing.T) {
	e := startApp(t, map[string]string{"RATE_PROXY_RPS": "1", "RATE_PROXY_BURST": "5"})
	limited := false
	for i := 0; i < 10; i++ {
		code, _ := postJSON(t, e.srv.URL+"/bot"+tok1+"/getMe", map[string]any{})
		if code == 429 {
			limited = true
		}
	}
	check(t, limited, "no rate limit")

	e2 := startApp(t, map[string]string{"RATE_PROXY_RPS": "1000", "RATE_PROXY_BURST": "1000"})
	banned := false
	for i := 0; i < 40; i++ {
		code, _ := postJSON(t, e2.srv.URL+fmt.Sprintf("/bot%d:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw9/getMe", 100000+i), map[string]any{})
		if code == 429 {
			banned = true
			break
		}
	}
	check(t, banned, "no ban for repeated invalid tokens")
}

func TestLegacyPlaintextMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"123456":{"id":123456,"token":"` + tok1 + `","username":"line2_bot","allowed_updates":null,"allowed_chats":[42]}}`
	os.WriteFile(filepath.Join(dir, "bots.json"), []byte(legacy), 0o600)
	e := startApp(t, map[string]string{"DATA_DIR": dir, "AUTO_RECEIVE": "false"})
	check(t, e.app.reg.get(123456) != nil && e.app.reg.get(123456).token() == tok1, "2.x bot not loaded")
	raw, _ := os.ReadFile(filepath.Join(dir, "bots.json"))
	check(t, !strings.Contains(string(raw), "AAHdqTcv"), "token still in clear text after migration: %s", raw)
	check(t, regexp.MustCompile(`"token_enc":\s*"v1:`).Match(raw), "token not encrypted: %s", raw)
}

func TestBackupRestore(t *testing.T) {
	e := startApp(t, map[string]string{"AUTO_RECEIVE": "false"})
	check(t, e.app.users.add("bkp", "green-lamppost-orbit-7", false) == nil, "add")
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	check(t, cliBackup([]string{"--out", out}) == 0, "backup")
	// restore into a new directory with the same key
	dir2 := t.TempDir()
	t.Setenv("DATA_DIR", dir2)
	check(t, cliRestore([]string{"--in", out}) == 0, "restore")
	b, _ := os.ReadFile(filepath.Join(dir2, "users.json"))
	check(t, strings.Contains(string(b), `"bkp"`), "user not restored")
	check(t, cliRestore([]string{"--in", out}) != 0, "overwrite without --force")
	// different key: rejected before writing anything
	dir3 := t.TempDir()
	t.Setenv("DATA_DIR", dir3)
	t.Setenv("MASTER_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	os.Remove(filepath.Join(dir3, "keyring.json"))
	check(t, cliRestore([]string{"--in", out}) != 0, "backup restored with a different key")
}
