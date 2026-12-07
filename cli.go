// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const usage = `tgproxy %s: a Telegram Bot API proxy with a web console.

Usage:
  tgproxy [serve]                      run the service (default)
  tgproxy user add <name> [--generate] [--must-change] [--password-stdin]
  tgproxy user passwd <name> [--generate] [--password-stdin]
  tgproxy user reset-mfa <name>        the user sets up MFA again at next sign-in
  tgproxy user unlock <name>           clear a lockout after failed attempts
  tgproxy user disable|enable <name>
  tgproxy user del <name>
  tgproxy user list
  tgproxy keygen                       generate a master key (MASTER_KEY)
  tgproxy rotate-key --new-key-file F  re-encrypt data with a new key (service stopped)
  tgproxy backup --out F.tar.gz [--with-logs]
  tgproxy restore --in F.tar.gz [--force]   (service stopped)
  tgproxy healthcheck                  used by the container HEALTHCHECK
  tgproxy version

Global option: -env <file>  (default: .env)
`

func runCommand(cmd string, args []string) int {
	switch cmd {
	case "serve":
		return serve()
	case "version", "-version", "--version":
		fmt.Println("tgproxy " + version)
		return 0
	case "help", "-h", "--help":
		fmt.Printf(usage, version)
		return 0
	case "keygen":
		fmt.Println(newMasterKey())
		fmt.Fprintln(os.Stderr, "\nStore it in a file readable only by the service (chmod 600) and point MASTER_KEY_FILE at it,")
		fmt.Fprintln(os.Stderr, "or keep it in a Docker/Kubernetes secret. Keep an offline copy too: without this key")
		fmt.Fprintln(os.Stderr, "stored bot tokens and MFA secrets can no longer be decrypted.")
		return 0
	case "healthcheck":
		return healthcheck()
	case "user":
		return cliUser(args)
	case "backup":
		return cliBackup(args)
	case "restore":
		return cliRestore(args)
	case "rotate-key":
		return cliRotateKey(args)
	}
	fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
	fmt.Fprintf(os.Stderr, usage, version)
	return 2
}

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	return 1
}

func hasFlag(args []string, f string) bool {
	for _, a := range args {
		if a == f {
			return true
		}
	}
	return false
}

func flagValue(args []string, f string) string {
	for i, a := range args {
		if a == f && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, f+"=") {
			return strings.TrimPrefix(a, f+"=")
		}
	}
	return ""
}

func positional(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "--") {
			if (a == "--out" || a == "--in" || a == "--new-key-file") && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// generatePassword returns 5 groups of 5 characters (about 140 bits), easy to read out.
func generatePassword() string {
	const alpha = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b strings.Builder
	buf := make([]byte, 1)
	for n := 0; n < 25; {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		if int(buf[0]) >= 256-256%len(alpha) {
			continue
		}
		if n > 0 && n%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(alpha[int(buf[0])%len(alpha)])
		n++
	}
	return b.String()
}

func askPassword(args []string, user string) (string, bool, error) {
	if hasFlag(args, "--generate") {
		return generatePassword(), true, nil
	}
	if hasFlag(args, "--password-stdin") {
		pw, err := readLine("")
		return pw, false, err
	}
	fmt.Fprintf(os.Stderr, "Password for %s: at least %d characters.\n", user, passwordMinLen)
	for {
		pw, err := readSecret("Password: ")
		if err != nil {
			return "", false, err
		}
		if err := checkPasswordPolicy(pw); err != nil {
			fmt.Fprintln(os.Stderr, "  "+policyMsg(err))
			continue
		}
		again, err := readSecret("Repeat the password: ")
		if err != nil {
			return "", false, err
		}
		if again != pw {
			fmt.Fprintln(os.Stderr, "  The passwords do not match, try again.")
			continue
		}
		return pw, false, nil
	}
}

func cliUser(args []string) int {
	pos := positional(args)
	if len(pos) < 1 {
		fmt.Fprintf(os.Stderr, usage, version)
		return 2
	}
	a, err := newApp(context.Background(), false)
	if err != nil {
		return fail("%v", err)
	}
	sub := pos[0]
	if sub == "list" {
		list := a.users.list()
		if len(list) == 0 {
			fmt.Println("No users yet. Create the first one with: tgproxy user add <name>")
			return 0
		}
		fmt.Printf("%-20s %-6s %-10s %-9s %-20s %s\n", "USER", "MFA", "STATUS", "RECOVERY", "LAST SIGN-IN", "IP")
		for _, u := range list {
			state := "active"
			switch {
			case u.Disabled:
				state = "disabled"
			case u.LockedUntil > nowF():
				state = "locked"
			}
			mfa := "no"
			if u.mfaEnrolled() {
				mfa = "yes"
			}
			last := "never"
			if u.LastLoginAt > 0 {
				last = time.Unix(int64(u.LastLoginAt), 0).Format("2006-01-02 15:04")
			}
			fmt.Printf("%-20s %-6s %-10s %-9d %-20s %s\n", u.Username, mfa, state, len(u.RecoveryCodes), last, u.LastLoginIP)
		}
		return 0
	}
	if len(pos) < 2 {
		return fail("missing username")
	}
	name := normUsername(pos[1])
	switch sub {
	case "add":
		pw, generated, err := askPassword(args, name)
		if err != nil {
			return fail("%v", err)
		}
		must := generated || hasFlag(args, "--must-change")
		if err := a.users.add(name, pw, must); err != nil {
			return fail("%s", policyMsg(err))
		}
		fmt.Printf("User %s created.\n", name)
		if generated {
			fmt.Printf("Temporary password: %s\n", pw)
			fmt.Println("Hand it over through a secure channel. It must be changed at first sign-in.")
		}
		fmt.Printf("At first sign-in the user sets up an authenticator app (within %s).\n", humanDur(a.cfg.EnrollWindow))
	case "passwd":
		pw, generated, err := askPassword(args, name)
		if err != nil {
			return fail("%v", err)
		}
		if err := a.users.setPassword(name, pw); err != nil {
			return fail("%s", policyMsg(err))
		}
		_ = a.users.update(name, func(u *User) error {
			u.SessionsValidFrom = nowF() // open sessions are no longer valid
			u.MustChangePw = generated
			return nil
		})
		fmt.Printf("Password for %s changed. Open sessions have been closed.\n", name)
		if generated {
			fmt.Printf("Temporary password: %s (must be changed at first sign-in)\n", pw)
		}
	case "reset-mfa":
		if err := a.users.resetMFA(name); err != nil {
			return fail("%v", err)
		}
		fmt.Printf("MFA for %s reset: they will set up the app again at next sign-in (within %s).\n", name, humanDur(a.cfg.EnrollWindow))
	case "unlock":
		if err := a.users.unlock(name); err != nil {
			return fail("%v", err)
		}
		fmt.Printf("%s unlocked.\n", name)
	case "disable", "enable":
		dis := sub == "disable"
		if err := a.users.update(name, func(u *User) error {
			u.Disabled = dis
			if dis {
				u.SessionsValidFrom = nowF()
			}
			return nil
		}); err != nil {
			return fail("%v", err)
		}
		fmt.Printf("%s %s.\n", name, map[bool]string{true: "disabled", false: "re-enabled"}[dis])
	case "del", "delete", "rm":
		if err := a.users.remove(name); err != nil {
			return fail("%v", err)
		}
		fmt.Printf("User %s deleted.\n", name)
	default:
		return fail("unknown subcommand: %s", sub)
	}
	secEvent(context.Background(), "cli_user_"+sub, "user", name)
	return 0
}

// ---------------------------------------------------------------- healthcheck

func healthcheck() int {
	addr := envStr("LISTEN_ADDR", ":8080")
	if a := envStr("ADMIN_LISTEN_ADDR", ""); a != "" {
		addr = a
	}
	host, port, ok := strings.Cut(addr, ":")
	if !ok {
		port = addr
	}
	if host == "" || host == "0.0.0.0" || host == "[::]" {
		host = "127.0.0.1"
	}
	scheme := "http"
	if envStr("TLS_CERT_FILE", "") != "" {
		scheme = "https"
	}
	c := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		// only to itself over loopback: the certificate is issued for the public name
		// loopback probe of this same process; no credentials are sent
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
	}}
	resp, err := c.Get(scheme + "://" + host + ":" + port + "/healthz") // fixed loopback URL
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- backup / restore

type manifest struct {
	App     string            `json:"app"`
	Version string            `json:"version"`
	Created string            `json:"created"`
	Files   map[string]string `json:"files"` // name -> sha256
}

var backupNameRe = regexp.MustCompile(`^(users\.json|bots\.json|chats\.json|keyring\.json|queue/[0-9]{1,20}\.json|log/[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl)$`)

func cliBackup(args []string) int {
	out := flagValue(args, "--out")
	if out == "" {
		out = "tgproxy-backup-" + time.Now().Format("20060102-150405") + ".tar.gz"
	}
	a, err := newApp(context.Background(), false)
	if err != nil {
		return fail("%v", err)
	}
	dir := a.cfg.DataDir
	names := []string{"users.json", "bots.json", "chats.json", "keyring.json"}
	q, _ := filepath.Glob(filepath.Join(dir, "queue", "*.json"))
	for _, f := range q {
		names = append(names, "queue/"+filepath.Base(f))
	}
	if hasFlag(args, "--with-logs") {
		l, _ := filepath.Glob(filepath.Join(dir, "log", "*.jsonl"))
		for _, f := range l {
			names = append(names, "log/"+filepath.Base(f))
		}
	}
	f, err := os.OpenFile(filepath.Clean(out), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // operator-supplied CLI path
	if err != nil {
		return fail("cannot create %s: %v", out, err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	man := manifest{App: "tgproxy", Version: version, Created: time.Now().UTC().Format(time.RFC3339), Files: map[string]string{}}
	// users.json is read under the users lock: consistent even while the service runs
	lk, _ := lockFile(filepath.Join(dir, "users.json.lock"), true)
	for _, n := range names {
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, filepath.FromSlash(n)))) // n is from a fixed list or Glob+Base
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			lk.Unlock()
			return fail("reading %s: %v", n, err)
		}
		sum := sha256.Sum256(b)
		man.Files[n] = hex.EncodeToString(sum[:])
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(b)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			lk.Unlock()
			return fail("%v", err)
		}
		_, _ = tw.Write(b)
	}
	lk.Unlock()
	mb, _ := json.MarshalIndent(man, "", "  ")
	_ = tw.WriteHeader(&tar.Header{Name: "MANIFEST.json", Mode: 0o600, Size: int64(len(mb)), ModTime: time.Now(), Typeflag: tar.TypeReg})
	_, _ = tw.Write(mb)
	if err := tw.Close(); err != nil {
		return fail("%v", err)
	}
	if err := gz.Close(); err != nil {
		return fail("%v", err)
	}
	if err := f.Close(); err != nil {
		return fail("%v", err)
	}
	fmt.Printf("Backup written to %s (%d files).\n", out, len(man.Files))
	fmt.Println("Secrets in the backup are encrypted: restoring it requires the same master key.")
	fmt.Println("Keep the key separate from the backup.")
	return 0
}

func cliRestore(args []string) int {
	in := flagValue(args, "--in")
	if in == "" {
		return fail("specify the file with --in")
	}
	a, err := newApp(context.Background(), false)
	if err != nil {
		return fail("%v", err)
	}
	dir := a.cfg.DataDir
	lk, err := lockFile(filepath.Join(dir, ".lock"), false)
	if err != nil {
		return fail("the service is running on %s: stop it before restoring", dir)
	}
	defer lk.Unlock()
	for _, n := range []string{"users.json", "bots.json"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil && !hasFlag(args, "--force") {
			return fail("%s already contains data (%s): use --force to overwrite it", dir, n)
		}
	}
	f, err := os.Open(filepath.Clean(in)) // operator-supplied CLI path
	if err != nil {
		return fail("%v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fail("invalid archive: %v", err)
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	var man manifest
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail("corrupted archive: %v", err)
		}
		// regular files with expected names only: no absolute paths, ".." or links
		if h.Typeflag != tar.TypeReg || (h.Name != "MANIFEST.json" && !backupNameRe.MatchString(h.Name)) {
			return fail("entry not allowed in the archive: %q", h.Name)
		}
		if h.Size > 2<<30 || total+h.Size > 8<<30 {
			return fail("archive too large")
		}
		total += h.Size
		b, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return fail("%v", err)
		}
		if h.Name == "MANIFEST.json" {
			if err := json.Unmarshal(b, &man); err != nil {
				return fail("invalid MANIFEST.json")
			}
			continue
		}
		files[h.Name] = b
	}
	if man.App != "tgproxy" || len(man.Files) == 0 {
		return fail("not a tgproxy backup")
	}
	for n, want := range man.Files {
		b, ok := files[n]
		sum := sha256.Sum256(b)
		if !ok || hex.EncodeToString(sum[:]) != want {
			return fail("file %s does not match the manifest: the archive is altered or incomplete", n)
		}
	}
	// check that the current master key opens the data before writing anything
	if kb, ok := files["keyring.json"]; ok {
		var kr keyring
		if json.Unmarshal(kb, &kr) != nil {
			return fail("invalid keyring.json")
		}
		if _, err := a.vault.Open("keyring:recovery", kr.RecoveryKey); err != nil {
			return fail("the configured master key does not open this backup: %v", err)
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		// n matched backupNameRe (fixed names, no "..", no absolute paths) and the manifest
		p := filepath.Clean(filepath.Join(dir, filepath.FromSlash(n))) // allowlisted archive name
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return fail("%v", err)
		}
		tmp := p + ".restore"
		if err := os.WriteFile(tmp, files[n], 0o600); err != nil {
			return fail("%v", err)
		}
		if err := os.Rename(tmp, p); err != nil {
			return fail("%v", err)
		}
	}
	_ = os.Remove(filepath.Join(dir, "sessions.json")) // sessions are never restored
	fmt.Printf("Restored %d files from %s (backup from %s, version %s).\n", len(names), in, man.Created, man.Version)
	return 0
}

// ---------------------------------------------------------------- key rotation

func cliRotateKey(args []string) int {
	nf := flagValue(args, "--new-key-file")
	if nf == "" {
		return fail("specify the new key with --new-key-file (generate it with 'tgproxy keygen')")
	}
	raw, err := os.ReadFile(filepath.Clean(nf)) // operator-supplied CLI path
	if err != nil {
		return fail("%v", err)
	}
	newKey, err := decodeMasterKey(string(raw))
	if err != nil {
		return fail("new key: %v", err)
	}
	a, err := newApp(context.Background(), false)
	if err != nil {
		return fail("%v", err)
	}
	dir := a.cfg.DataDir
	lk, err := lockFile(filepath.Join(dir, ".lock"), false)
	if err != nil {
		return fail("the service is running: stop it before rotating the key")
	}
	defer lk.Unlock()
	nv, err := newVault(newKey)
	if err != nil {
		return fail("%v", err)
	}
	nv.recovery = a.vault.recovery
	// safety backup before touching any file (opens with the old key)
	pre := filepath.Join(dir, "pre-rotate-"+time.Now().Format("20060102-150405")+".tar.gz")
	lk.Unlock()
	if code := cliBackup([]string{"--out", pre}); code != 0 {
		return fail("safety backup failed: rotation cancelled")
	}
	if lk, err = lockFile(filepath.Join(dir, ".lock"), false); err != nil {
		return fail("the service was started during the rotation: cancelled")
	}

	// bots: decrypt with the old key, save with the new one
	states, _, err := a.reg.decodeStates()
	if err != nil {
		return fail("%v", err)
	}
	// users: TOTP secrets
	var rerr error
	err = a.users.tx(func() (bool, error) {
		for _, u := range a.users.users {
			if u.TOTPSecretEnc == "" {
				continue
			}
			plain, err := a.vault.Open("totp:"+u.Username, u.TOTPSecretEnc)
			if err != nil {
				return false, fmt.Errorf("user %s: %w", u.Username, err)
			}
			if u.TOTPSecretEnc, rerr = nv.Seal("totp:"+u.Username, plain); rerr != nil {
				return false, rerr
			}
		}
		return true, nil
	})
	if err != nil {
		return fail("%v", err)
	}
	a.vault = nv
	for _, st := range states {
		a.reg.bots[st.ID] = &Bot{app: a, st: st}
	}
	a.reg.save()
	var kr keyring
	if kr.RecoveryKey, err = nv.Seal("keyring:recovery", base64Std(nv.recovery)); err != nil {
		return fail("%v", err)
	}
	if err := writeJSONFile(filepath.Join(dir, "keyring.json"), kr); err != nil {
		return fail("%v", err)
	}
	fmt.Println("Data re-encrypted with the new key. Now update MASTER_KEY / MASTER_KEY_FILE and restart the service.")
	fmt.Println("Take a new backup: older ones open only with the old key.")
	return 0
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
