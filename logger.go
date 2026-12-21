package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	logMaxBytes        = 5 * 1024 * 1024
	logRetentionAge    = 7 * 24 * time.Hour
	logRotateRetryWait = 30 * time.Second
)

// Logger writes minimal, non-sensitive operational logs with size rotation and age cleanup.
// Headers, request/response bodies, query strings, and tokens are never logged.
type Logger struct {
	mu              sync.Mutex
	path            string
	dir             string
	base            string
	file            *os.File
	size            int64
	maxBytes        int64
	retentionAge    time.Duration
	lastRotateError time.Time
	console         bool
	closed          bool
}

func NewLogger(logPath string, alsoConsole bool) *Logger {
	l := &Logger{
		path:         logPath,
		maxBytes:     logMaxBytes,
		retentionAge: logRetentionAge,
		console:      alsoConsole,
	}
	if logPath != "" {
		l.dir = filepath.Dir(logPath)
		l.base = filepath.Base(logPath)
		l.cleanupOldLocked()
	}
	return l
}

func (l *Logger) Log(kind, msg string) {
	if l == nil {
		return
	}
	line := fmt.Sprintf("%s | %s | %s\n", time.Now().Format("2006-01-02 15:04:05"), kind, msg)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}

	if l.console {
		_, _ = os.Stdout.WriteString(line)
	}
	if l.path == "" {
		return
	}
	if err := l.ensureOpenLocked(); err != nil {
		return
	}
	if l.size+int64(len(line)) > l.maxBytes && time.Since(l.lastRotateError) >= logRotateRetryWait {
		l.rotateLocked()
		if err := l.ensureOpenLocked(); err != nil {
			return
		}
	}
	n, err := l.file.WriteString(line)
	if err == nil {
		l.size += int64(n)
	}
}

func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

func (l *Logger) ensureOpenLocked() error {
	if l.file != nil {
		return nil
	}
	if l.dir != "" {
		_ = os.MkdirAll(l.dir, 0o750)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	} else {
		l.size = 0
	}
	l.file = f
	return nil
}

func (l *Logger) rotateLocked() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	rotated := l.path + ".1"
	_ = os.Remove(rotated)
	if err := os.Rename(l.path, rotated); err != nil {
		// Back off rotation attempts if another process temporarily holds the file.
		l.lastRotateError = time.Now()
		return
	}
	l.size = 0
	l.lastRotateError = time.Time{}
	l.cleanupOldLocked()
}

func (l *Logger) cleanupOldLocked() {
	if l.dir == "" || l.base == "" {
		return
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	prefix := l.base + "."
	cutoff := time.Now().Add(-l.retentionAge)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(l.dir, entry.Name()))
		}
	}
}
