// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

//go:build !(linux || darwin || freebsd || openbsd || netbsd)

package main

import (
	"bufio"
	"os"
	"strings"
)

// On these systems the password is echoed while typed: use --password-stdin
// from a script, or --generate.
func readSecret(prompt string) (string, error) {
	os.Stderr.WriteString("(warning: input will be visible) ")
	return readLine(prompt)
}

func readLine(prompt string) (string, error) {
	os.Stderr.WriteString(prompt)
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// one reader for the whole process, so piped input never loses lines
var stdinReader = bufio.NewReader(os.Stdin)
