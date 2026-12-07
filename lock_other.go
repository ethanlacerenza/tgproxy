// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

//go:build !unix

package main

import (
	"os"
	"path/filepath"
)

// On non-Unix systems the lock is advisory only: the file is created but not
// locked. Stop the service before running administrative commands.
type fileLock struct{ f *os.File }

func lockFile(path string, wait bool) (*fileLock, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &fileLock{f: f}, nil
}

func (l *fileLock) Unlock() {
	if l != nil && l.f != nil {
		l.f.Close()
	}
}
