// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Addresses the proxy must never contact on behalf of machine software
// (webhooks): cloud metadata, link-local, multicast...
var alwaysBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, AWS/GCP/Azure metadata
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS metadata over IPv6
}

var privateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT / Tailscale
	netip.MustParsePrefix("fc00::/7"),
}

var loopbackNets = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

func inAny(a netip.Addr, list []netip.Prefix) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var errBlockedDest = errors.New("destination not allowed")

// destAllowed decides whether an IP may be used as a webhook target.
func (a *App) destAllowed(ip netip.Addr) error {
	ip = ip.Unmap()
	switch {
	case inAny(ip, alwaysBlocked):
		return fmt.Errorf("%w: reserved address %s", errBlockedDest, ip)
	case inAny(ip, loopbackNets) && !a.cfg.WebhookAllowLoopback:
		return fmt.Errorf("%w: loopback address %s", errBlockedDest, ip)
	case inAny(ip, privateNets) && !a.cfg.WebhookAllowPrivate:
		return fmt.Errorf("%w: private network %s (allow it with WEBHOOK_ALLOW_PRIVATE=true)", errBlockedDest, ip)
	}
	return nil
}

// checkWebhookURL validates a setWebhook URL before accepting it.
func (a *App) checkWebhookURL(raw string) error {
	if len(raw) > 2048 {
		return errors.New("URL too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("invalid URL")
	}
	if u.Fragment != "" {
		return errors.New("URL fragments are not allowed")
	}
	host := strings.ToLower(u.Hostname())
	if len(a.cfg.WebhookAllowedHosts) > 0 && !a.cfg.WebhookAllowedHosts[host] {
		return errors.New("host not listed in WEBHOOK_ALLOWED_HOSTS")
	}
	if port := u.Port(); port != "" {
		if n, err := net.LookupPort("tcp", port); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid port")
		}
	}
	// literal IPs are checked now; host names are checked at connect time
	if ip, err := netip.ParseAddr(host); err == nil {
		return a.destAllowed(ip)
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if !a.cfg.WebhookAllowLoopback {
			return fmt.Errorf("%w: localhost", errBlockedDest)
		}
	}
	return nil
}

// newWebhookClient returns the HTTP client for machine-software webhooks. The
// check runs on the actual IP at connect time (Control), so a DNS answer that
// changes between validation and request cannot bypass it.
func (a *App) newWebhookClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errBlockedDest
			}
			return a.destAllowed(ap.Addr())
		},
	}
	tr := &http.Transport{
		Proxy:                 nil, // never through an environment proxy: it would bypass the check
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          50,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect could point into the internal network
		},
	}
}

func newTelegramClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 200
	tr.MaxIdleConnsPerHost = 64
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.TLSHandshakeTimeout = 15 * time.Second
	// no ResponseHeaderTimeout: getUpdates against Telegram is a long poll.
	// Time limits come from each call's context.
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}
