// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"encoding/base32"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238, appendix B (SHA1, 8 digits)
	key := []byte("12345678901234567890")
	cases := map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}
	for ts, want := range cases {
		if got := hotp(key, uint64(ts/30), 8); got != want {
			t.Errorf("T=%d: got %s want %s", ts, got, want)
		}
	}
}

func TestTOTPVerifyWindowAndReplay(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1111111111, 0)
	code := totpAt(secret, now)
	step := verifyTOTP(secret, code, now, 0)
	if step != now.Unix()/30 {
		t.Fatalf("valid code rejected: %d", step)
	}
	if verifyTOTP(secret, code, now, step) != -1 {
		t.Fatal("reuse of the same code accepted")
	}
	if verifyTOTP(secret, totpAt(secret, now.Add(-30*time.Second)), now, 0) < 0 {
		t.Fatal("previous step (clock behind) rejected")
	}
	if verifyTOTP(secret, totpAt(secret, now.Add(-90*time.Second)), now, 0) != -1 {
		t.Fatal("90-second-old code accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12 34 5"} {
		if verifyTOTP(secret, bad, now, 0) != -1 {
			t.Fatalf("invalid format accepted: %q", bad)
		}
	}
}

func TestArgon2(t *testing.T) {
	h, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected format: %s", h)
	}
	if ok, re := verifyPassword("correct horse battery staple", h); !ok || re {
		t.Fatal("correct password rejected or unexpected rehash")
	}
	if ok, _ := verifyPassword("correct horse battery stapl", h); ok {
		t.Fatal("wrong password accepted")
	}
	if ok, _ := verifyPassword("x", "$argon2id$v=19$m=999999999,t=3,p=2$AAAA$AAAA"); ok {
		t.Fatal("malformed hash accepted")
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, pw := range []string{"short", "elevenchars", strings.Repeat("x", 129), "tab\tinside-pw", "bad\xffutf8-password"} {
		if checkPasswordPolicy(pw) == nil {
			t.Errorf("password outside the policy accepted: %q", pw)
		}
	}
	for _, pw := range []string{"twelve chars", "password1234", "green-lamppost-orbit-7", strings.Repeat("x", 128)} {
		if err := checkPasswordPolicy(pw); err != nil {
			t.Errorf("valid password rejected: %q (%v)", pw, err)
		}
	}
}

func TestVaultContextBinding(t *testing.T) {
	v, err := newVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := v.Seal("bot-token:1", "123456:secret")
	if pt, err := v.Open("bot-token:1", ct); err != nil || pt != "123456:secret" {
		t.Fatal("decryption failed")
	}
	if _, err := v.Open("bot-token:2", ct); err == nil {
		t.Fatal("value moved to another context was decrypted")
	}
	tampered := ct[:len(ct)-2] + "AA"
	if _, err := v.Open("bot-token:1", tampered); err == nil {
		t.Fatal("tampered value was decrypted")
	}
	other, _ := newVault(append(make([]byte, 31), 1))
	if _, err := other.Open("bot-token:1", ct); err == nil {
		t.Fatal("decrypted with a different key")
	}
}

func TestRedact(t *testing.T) {
	tok := fakeToken("1111111111", "FAKEfake")
	in := `Post "https://api.telegram.org/bot` + tok + `/setWebhook": dial tcp: timeout`
	out := redact(in)
	if strings.Contains(out, "FAKEfake") || !strings.Contains(out, "1111111111:[REDACTED]") {
		t.Fatalf("token not masked: %s", out)
	}
	if got := redactURL("https://user:pass@example.com/hook"); strings.Contains(got, "pass") {
		t.Fatalf("URL credentials not masked: %s", got)
	}
	if got := redactPath("/bot" + tok + "/sendMessage"); got != "/bot1111111111:[REDACTED]/sendMessage" {
		t.Fatalf("path not masked: %s", got)
	}
	p := redactValue(map[string]any{"url": "https://x", "secret_token": "s3cr3t"}).(map[string]any)
	if p["secret_token"] != "[REDACTED]" {
		t.Fatal("secret_token stored in clear text")
	}
}

func TestSSRFGuard(t *testing.T) {
	a := &App{}
	for _, ip := range []string{"169.254.169.254", "127.0.0.1", "::1", "10.1.2.3", "192.168.1.10", "0.0.0.0", "fe80::1", "fd00:ec2::254", "::ffff:169.254.169.254"} {
		if a.destAllowed(netip.MustParseAddr(ip)) == nil {
			t.Errorf("%s not blocked", ip)
		}
	}
	if err := a.destAllowed(netip.MustParseAddr("149.154.167.220")); err != nil {
		t.Errorf("public IP blocked: %v", err)
	}
	a.cfg.WebhookAllowPrivate = true
	if a.destAllowed(netip.MustParseAddr("192.168.1.10")) != nil {
		t.Error("private network not allowed with WEBHOOK_ALLOW_PRIVATE")
	}
	if a.destAllowed(netip.MustParseAddr("169.254.169.254")) == nil {
		t.Error("cloud metadata allowed with WEBHOOK_ALLOW_PRIVATE")
	}
	for _, u := range []string{"http://localhost/x", "http://169.254.169.254/latest", "ftp://x/y", "https://", "http://[::1]:8080/"} {
		if a.checkWebhookURL(u) == nil {
			t.Errorf("URL not blocked: %s", u)
		}
	}
}

func TestClientIPTrustedProxies(t *testing.T) {
	a := &App{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9, 10.0.0.7")
	if got := a.clientIP(r); got != "203.0.113.9" {
		t.Fatalf("IP from trusted proxy: %s", got)
	}
	r.RemoteAddr = "198.51.100.1:1234" // untrusted: X-Forwarded-For ignored
	if got := a.clientIP(r); got != "198.51.100.1" {
		t.Fatalf("X-Forwarded-For accepted from an arbitrary client: %s", got)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(1, 3)
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatal("burst rejected")
		}
	}
	if ok, wait := l.Allow("k"); ok || wait <= 0 {
		t.Fatal("limit not enforced")
	}
	if ok, _ := l.Allow("altra"); !ok {
		t.Fatal("keys not independent")
	}
	p := newPenalty(time.Minute, 3, time.Minute)
	p.Hit("ip")
	p.Hit("ip")
	if !p.Hit("ip") {
		t.Fatal("ban not applied at threshold")
	}
	if b, _ := p.Banned("ip"); !b {
		t.Fatal("IP not banned")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := newRecoveryCodes()
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Fatalf("invalid or duplicate code: %s", c)
		}
		seen[c] = true
	}
	if normRecovery(" abcde-fghjk ") != "ABCDEFGHJK" {
		t.Fatal("normalization")
	}
}

// fakeToken builds a syntactically valid but fake bot token at runtime, so the
// source holds no literal that secret scanners mistake for a real credential.
func fakeToken(id, fill string) string {
	return id + ":" + strings.Repeat(fill, 40)[:35]
}

func TestValidators(t *testing.T) {
	good := fakeToken("123456789", "TestOnly-0")
	if !validToken(good) {
		t.Fatal("real-format token rejected")
	}
	for _, tok := range []string{"123:abc", "abc:" + good[10:], good[:len(good)-4] + "?x=1", good[:30] + "#" + good[30:]} {
		if validToken(tok) {
			t.Errorf("invalid token accepted: %s", tok)
		}
	}
	for _, p := range []string{"../etc/passwd", "photos/../../x", "/abs", "a//b", "a/b?c"} {
		if validFilePath(p) {
			t.Errorf("invalid file path accepted: %s", p)
		}
	}
	if !validFilePath("photos/file_12.jpg") || !validFilePath("documents/file_3.pdf") {
		t.Fatal("valid file path rejected")
	}
	if methodRe.MatchString("sendMessage?x") || !methodRe.MatchString("sendMessage") {
		t.Fatal("method validation")
	}
}

func TestQREncodeSizes(t *testing.T) {
	for _, n := range []int{1, 50, 120, 300, 1000} {
		q, err := encodeQR([]byte(strings.Repeat("x", n)))
		if err != nil || q.size != q.ver*4+17 {
			t.Fatalf("len %d: %v", n, err)
		}
	}
	if _, err := encodeQR(make([]byte, 5000)); err == nil {
		t.Fatal("oversized data accepted")
	}
}
