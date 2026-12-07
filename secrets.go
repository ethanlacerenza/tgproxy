// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Vault encrypts secrets stored on disk (bot tokens, webhook secrets, TOTP
// secrets) with AES-256-GCM. Each value is bound to its context through the
// additional authenticated data: a value copied into another field won't decrypt.
type Vault struct {
	aead     cipher.AEAD
	recovery []byte // HMAC key for recovery codes, loaded from the keyring
}

const sealPrefix = "v1:"

func decodeMasterKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != 32 {
				return nil, errors.New("the key must be 32 bytes encoded in base64 (use 'tgproxy keygen')")
			}
			return b, nil
		}
	}
	return nil, errors.New("the key is not valid base64 (use 'tgproxy keygen')")
}

func newMasterKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newVault(master []byte) (*Vault, error) {
	if len(master) != 32 {
		return nil, errors.New("master key has the wrong length")
	}
	encKey, err := hkdf.Key(sha256.New, master, nil, "tgproxy/v1/storage", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// The keyring holds random internal keys encrypted with the master key, so
// rotating the master key does not invalidate recovery codes.
type keyring struct {
	RecoveryKey string `json:"recovery_key"`
}

func (v *Vault) loadKeyring(path string) error {
	var kr keyring
	err := readJSONFile(path, &kr)
	if errors.Is(err, os.ErrNotExist) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		if kr.RecoveryKey, err = v.Seal("keyring:recovery", base64.StdEncoding.EncodeToString(raw)); err != nil {
			return err
		}
		if err := writeJSONFile(path, kr); err != nil {
			return err
		}
		v.recovery = raw
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := v.Open("keyring:recovery", kr.RecoveryKey)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	if v.recovery, err = base64.StdEncoding.DecodeString(plain); err != nil || len(v.recovery) != 32 {
		return errors.New("keyring is corrupted")
	}
	return nil
}

// devMasterKey creates a key in DATA_DIR/.master.key (development only).
// In production the key must live outside the data directory.
func devMasterKey(dataDir string) ([]byte, error) {
	p := filepath.Clean(filepath.Join(dataDir, ".master.key"))
	if b, err := os.ReadFile(p); err == nil {
		return decodeMasterKey(string(b))
	}
	k := newMasterKey()
	if err := os.WriteFile(p, []byte(k+"\n"), 0o600); err != nil {
		return nil, err
	}
	return decodeMasterKey(k)
}

func (v *Vault) Seal(context, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := v.aead.Seal(nonce, nonce, []byte(plain), []byte(context))
	return sealPrefix + base64.RawURLEncoding.EncodeToString(ct), nil
}

func (v *Vault) Open(context, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if !strings.HasPrefix(sealed, sealPrefix) {
		return "", errors.New("unknown ciphertext format")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, sealPrefix))
	if err != nil || len(raw) < v.aead.NonceSize()+v.aead.Overhead() {
		return "", errors.New("ciphertext is corrupted")
	}
	ns := v.aead.NonceSize()
	pt, err := v.aead.Open(nil, raw[:ns], raw[ns:], []byte(context))
	if err != nil {
		return "", errors.New("cannot decrypt: different master key or tampered file")
	}
	return string(pt), nil
}

// randToken returns n random bytes encoded as base64url.
func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
