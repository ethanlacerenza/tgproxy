// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds all settings. They come only from environment variables
// (or from a .env file when running without a container).
type Config struct {
	Env string // production | development

	TelegramAPI string
	DataDir     string

	Listen      string // data plane: /bot<TOKEN>/..., /file/bot..., /tg-webhook/...
	AdminListen string // admin plane: /ui, /api, /docs. Empty = same listener as Listen

	TLSCertFile       string
	TLSKeyFile        string
	TrustedProxies    []netip.Prefix
	PublicOrigin      string // e.g. https://tgproxy.example.com (used for Origin checks)
	AllowInsecureHTTP bool

	UpdateMode string // polling | webhook
	PublicURL  string

	BotTokens      []string
	AllowedBotIDs  map[int64]bool
	AllowedChatIDs []int64
	AutoReceive    bool
	AutoRegister   bool
	ChatFilterOpen bool // true = with no authorized chats everything passes (2.x behaviour)

	MasterKey     []byte
	MasterKeyFile string

	SessionIdle     time.Duration
	SessionMax      time.Duration
	LoginMaxFail    int
	LockoutBase     time.Duration
	LockoutMax      time.Duration
	MFAIssuer       string
	EnrollWindow    time.Duration
	CookieSecure    bool
	RateProxyRPS    float64
	RateProxyBurst  int
	RateBotRPS      float64
	RateBotBurst    int
	RateAdminRPS    float64
	RateAdminBurst  int
	RateAuthPerMin  float64
	RateAuthBurst   int
	MaxBodyBytes    int64
	MaxInflightBody int64

	WebhookAllowPrivate  bool
	WebhookAllowLoopback bool // development and tests only
	WebhookAllowedHosts  map[string]bool

	UpstreamTimeout   time.Duration
	PollTimeout       int
	MaxClientLongPoll int
	RetentionDays     int
	MemoryCalls       int
	StoreBodies       bool

	LogLevel  string
	LogFormat string
}

func (c Config) production() bool { return c.Env == "production" }

func envStr(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(envStr(name, "")); err == nil {
		return n
	}
	return def
}

func envFloat(name string, def float64) float64 {
	if n, err := strconv.ParseFloat(envStr(name, ""), 64); err == nil {
		return n
	}
	return def
}

func envBool(name string, def bool) bool {
	v := strings.ToLower(envStr(name, ""))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func envList(name string) []string {
	var out []string
	for _, s := range strings.Split(os.Getenv(name), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// loadConfig reads the environment. Invalid values are collected and
// returned together, so the operator can fix them all in one go.
func loadConfig() (Config, []string, error) {
	var errs, warns []string
	c := Config{
		Env:               strings.ToLower(envStr("TGPROXY_ENV", "production")),
		TelegramAPI:       strings.TrimRight(envStr("TELEGRAM_API_BASE", "https://api.telegram.org"), "/"),
		DataDir:           envStr("DATA_DIR", "data"),
		Listen:            envStr("LISTEN_ADDR", ":8080"),
		AdminListen:       envStr("ADMIN_LISTEN_ADDR", ""),
		TLSCertFile:       envStr("TLS_CERT_FILE", ""),
		TLSKeyFile:        envStr("TLS_KEY_FILE", ""),
		PublicOrigin:      strings.TrimRight(envStr("PUBLIC_ORIGIN", ""), "/"),
		AllowInsecureHTTP: envBool("ALLOW_INSECURE_HTTP", false),
		UpdateMode:        strings.ToLower(envStr("UPDATE_MODE", "polling")),
		PublicURL:         strings.TrimRight(envStr("PUBLIC_URL", ""), "/"),
		BotTokens:         envList("BOT_TOKENS"),
		AllowedBotIDs:     map[int64]bool{},
		AutoReceive:       envBool("AUTO_RECEIVE", true),
		AutoRegister:      envBool("AUTO_REGISTER", false),
		ChatFilterOpen:    strings.ToLower(envStr("CHAT_FILTER_DEFAULT", "closed")) == "open",
		MasterKeyFile:     envStr("MASTER_KEY_FILE", ""),
		SessionIdle:       time.Duration(envInt("SESSION_IDLE_MINUTES", 30)) * time.Minute,
		SessionMax:        time.Duration(envInt("SESSION_MAX_HOURS", 12)) * time.Hour,
		LoginMaxFail:      envInt("LOGIN_MAX_FAILURES", 5),
		LockoutBase:       time.Duration(envInt("LOCKOUT_MINUTES", 15)) * time.Minute,
		LockoutMax:        time.Duration(envInt("LOCKOUT_MAX_MINUTES", 240)) * time.Minute,
		MFAIssuer:         envStr("MFA_ISSUER", "tgproxy"),
		EnrollWindow:      time.Duration(envInt("ENROLL_WINDOW_HOURS", 72)) * time.Hour,
		RateProxyRPS:      envFloat("RATE_PROXY_RPS", 50),
		RateProxyBurst:    envInt("RATE_PROXY_BURST", 100),
		RateBotRPS:        envFloat("RATE_BOT_RPS", 40),
		RateBotBurst:      envInt("RATE_BOT_BURST", 80),
		RateAdminRPS:      envFloat("RATE_ADMIN_RPS", 20),
		RateAdminBurst:    envInt("RATE_ADMIN_BURST", 60),
		RateAuthPerMin:    envFloat("RATE_AUTH_PER_MINUTE", 10),
		RateAuthBurst:     envInt("RATE_AUTH_BURST", 10),
		MaxBodyBytes:      int64(envInt("MAX_BODY_MB", 50)) << 20,
		MaxInflightBody:   int64(envInt("MAX_INFLIGHT_BODY_MB", 256)) << 20,

		WebhookAllowPrivate:  envBool("WEBHOOK_ALLOW_PRIVATE", false),
		WebhookAllowLoopback: envBool("WEBHOOK_ALLOW_LOOPBACK", false),
		WebhookAllowedHosts:  map[string]bool{},

		UpstreamTimeout:   time.Duration(envInt("UPSTREAM_TIMEOUT", 120)) * time.Second,
		PollTimeout:       envInt("POLL_TIMEOUT", 50),
		MaxClientLongPoll: envInt("MAX_CLIENT_LONGPOLL", 60),
		RetentionDays:     envInt("LOG_RETENTION_DAYS", 30),
		MemoryCalls:       envInt("LOG_MEMORY", 20000),
		StoreBodies:       envBool("LOG_STORE_BODIES", true),
		LogLevel:          strings.ToLower(envStr("LOG_LEVEL", "info")),
		LogFormat:         strings.ToLower(envStr("LOG_FORMAT", "json")),
	}
	if c.Env != "production" && c.Env != "development" {
		errs = append(errs, "TGPROXY_ENV must be 'production' or 'development'")
	}
	switch v := strings.ToLower(envStr("CHAT_FILTER_DEFAULT", "closed")); v {
	case "open", "closed":
	default:
		errs = append(errs, "CHAT_FILTER_DEFAULT must be 'open' or 'closed'")
	}
	for _, s := range envList("ALLOWED_BOT_IDS") {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil || id <= 0 {
			errs = append(errs, "ALLOWED_BOT_IDS: invalid value: "+s)
			continue
		}
		c.AllowedBotIDs[id] = true
	}
	for _, s := range envList("ALLOWED_CHAT_IDS") {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			errs = append(errs, "ALLOWED_CHAT_IDS: invalid value: "+s)
			continue
		}
		c.AllowedChatIDs = append(c.AllowedChatIDs, id)
	}
	for _, h := range envList("WEBHOOK_ALLOWED_HOSTS") {
		c.WebhookAllowedHosts[strings.ToLower(h)] = true
	}
	for _, s := range envList("TRUSTED_PROXIES") {
		p, err := parsePrefix(s)
		if err != nil {
			errs = append(errs, "TRUSTED_PROXIES: "+err.Error())
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	if envBool("TRUST_PROXY_HEADERS", false) && len(c.TrustedProxies) == 0 {
		// 2.x compatibility: it used to trust anyone, now only a local reverse proxy
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}
		warns = append(warns, "TRUST_PROXY_HEADERS is deprecated: using TRUSTED_PROXIES=127.0.0.1/32,::1/128. Set the CIDRs of your reverse proxy instead.")
	}
	if os.Getenv("ADMIN_KEY") != "" {
		warns = append(warns, "ADMIN_KEY is no longer used: sign-in now requires a username, a password and MFA. Remove it from .env and create a user with 'tgproxy user add'.")
	}
	if c.UpdateMode != "polling" && c.UpdateMode != "webhook" {
		errs = append(errs, "UPDATE_MODE must be 'polling' or 'webhook'")
	}
	if c.UpdateMode == "webhook" && !strings.HasPrefix(c.PublicURL, "https://") {
		errs = append(errs, "UPDATE_MODE=webhook requires PUBLIC_URL=https://... reachable by Telegram")
	}
	if c.PublicOrigin != "" && !strings.HasPrefix(c.PublicOrigin, "https://") && !strings.HasPrefix(c.PublicOrigin, "http://") {
		errs = append(errs, "PUBLIC_ORIGIN must start with https:// (e.g. https://tgproxy.example.com)")
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, "TLS_CERT_FILE and TLS_KEY_FILE must be set together")
	}
	if c.MemoryCalls < 1000 {
		c.MemoryCalls = 1000
	}
	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes > 100<<20 {
		c.MaxBodyBytes = 50 << 20
	}
	if c.MaxInflightBody < c.MaxBodyBytes {
		c.MaxInflightBody = c.MaxBodyBytes
	}
	if c.LoginMaxFail < 3 {
		c.LoginMaxFail = 3
	}
	if c.SessionIdle < time.Minute {
		c.SessionIdle = 30 * time.Minute
	}
	if c.SessionMax < c.SessionIdle {
		c.SessionMax = c.SessionIdle
	}

	// the master key comes from MASTER_KEY or from a file (Docker/Kubernetes secret)
	if raw := os.Getenv("MASTER_KEY"); raw != "" {
		k, err := decodeMasterKey(raw)
		if err != nil {
			errs = append(errs, "MASTER_KEY: "+err.Error())
		}
		c.MasterKey = k
	} else if c.MasterKeyFile != "" {
		b, err := os.ReadFile(filepath.Clean(c.MasterKeyFile)) // path set by the operator
		if err != nil {
			errs = append(errs, "MASTER_KEY_FILE: cannot read the file")
		} else if k, err := decodeMasterKey(string(b)); err != nil {
			errs = append(errs, "MASTER_KEY_FILE: "+err.Error())
		} else {
			c.MasterKey = k
		}
	}

	tlsNative := c.TLSCertFile != ""
	behindProxy := len(c.TrustedProxies) > 0
	c.CookieSecure = tlsNative || behindProxy || c.production()

	if c.production() {
		if c.MasterKey == nil {
			errs = append(errs, "production requires MASTER_KEY or MASTER_KEY_FILE (generate a key with 'tgproxy keygen')")
		}
		if !tlsNative && !behindProxy && !c.AllowInsecureHTTP {
			errs = append(errs, "production requires HTTPS: set TLS_CERT_FILE/TLS_KEY_FILE, or TRUSTED_PROXIES if a reverse proxy (Caddy, nginx, Traefik) terminates TLS. Isolated networks only: ALLOW_INSECURE_HTTP=true")
		}
		if c.AutoRegister {
			errs = append(errs, "AUTO_REGISTER=true is not allowed in production: anyone could use the proxy with their own bot")
		}
		if c.WebhookAllowLoopback {
			errs = append(errs, "WEBHOOK_ALLOW_LOOPBACK is for development and tests only")
		}
		if c.AllowInsecureHTTP && !tlsNative && !behindProxy {
			c.CookieSecure = false
			warns = append(warns, "ALLOW_INSECURE_HTTP=true: passwords, cookies and tokens travel in clear text. Use it only on isolated networks.")
		}
	} else {
		warns = append(warns, "TGPROXY_ENV=development: production checks are disabled")
		if !tlsNative && !behindProxy {
			c.CookieSecure = false
		}
	}
	if c.ChatFilterOpen {
		warns = append(warns, "CHAT_FILTER_DEFAULT=open: a bot with no authorized chats accepts commands from anyone")
	}
	if len(errs) > 0 {
		return c, warns, errors.New(strings.Join(errs, "\n  - "))
	}
	return c, warns, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("invalid CIDR: %s", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address: %s", s)
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}
