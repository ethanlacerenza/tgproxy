// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238 TOTP is defined over HMAC-SHA1; authenticator apps expect it
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP per RFC 6238: HMAC-SHA1, 6 digits, 30-second step. Every authenticator
// app (Google Authenticator, Authy, 1Password, Aegis, Microsoft Authenticator)
// supports these parameters out of the box.
const (
	totpDigits = 6
	totpPeriod = 30
	totpSkew   = 1 // accept the previous and next step (imperfect clocks)
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20) // 160 bits, as recommended by RFC 4226
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b32.EncodeToString(b)
}

func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key) // HMAC-SHA1 as required by RFC 4226/6238, not a bare hash
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod)
}

func totpAt(secret string, t time.Time) string {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	step := t.Unix() / totpPeriod
	if step < 0 {
		return ""
	}
	return hotp(key, uint64(step), totpDigits) // step >= 0 checked above
}

// verifyTOTP returns the accepted step (used to prevent code reuse) or -1.
// lastStep is the last step already used by this user.
func verifyTOTP(secret, code string, now time.Time, lastStep int64) int64 {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return -1
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return -1
		}
	}
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return -1
	}
	cur := now.Unix() / totpPeriod
	found := int64(-1)
	// always check every step in the window so timing does not vary
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		step := cur + d
		if step < 0 {
			continue
		}
		want := hotp(key, uint64(step), totpDigits) // step >= 0 checked above
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > lastStep && found < 0 {
			found = step
		}
	}
	return found
}

func otpauthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(totpDigits))
	v.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// ---------------------------------------------------------------- recovery codes

const recoveryAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O, 1/I/L
const recoveryCount = 10

func newRecoveryCodes() []string {
	out := make([]string, recoveryCount)
	for i := range out {
		var sb strings.Builder
		buf := make([]byte, 10)
		for j := 0; j < 10; {
			if _, err := rand.Read(buf[:1]); err != nil {
				panic(err)
			}
			// rejection sampling: uniform distribution over the alphabet
			if v := int(buf[0]); v < 256-256%len(recoveryAlphabet) {
				if j == 5 {
					sb.WriteByte('-')
				}
				sb.WriteByte(recoveryAlphabet[v%len(recoveryAlphabet)])
				j++
			}
		}
		out[i] = sb.String()
	}
	return out
}

func normRecovery(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Codes are stored as HMACs under a keyring key protected by the master key:
// a stolen users.json cannot be brute-forced offline without that key.
func (v *Vault) recoveryHash(username, code string) string {
	m := hmac.New(sha256.New, v.recovery)
	m.Write([]byte(username + "\x00" + normRecovery(code)))
	return hex.EncodeToString(m.Sum(nil))
}
