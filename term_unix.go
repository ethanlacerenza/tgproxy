// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

//go:build linux || darwin || freebsd || openbsd || netbsd

package main

import (
	"bufio"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// readSecret reads one line from the terminal without echoing it. When input is
// not a terminal (pipe, script) it reads the line as is.
func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	t, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return readLine(prompt)
	}
	os.Stderr.WriteString(prompt)
	old := *t
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ISIG
	t.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, t); err != nil {
		return "", err
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlSetTermios, &old)
		os.Stderr.WriteString("\n")
	}()
	line, err := stdinReader.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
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
