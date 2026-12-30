// Package diag provides persistent crash and trace logging so failures that
// terminate a Windows GUI process remain diagnosable after the window vanishes.
package diag

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"
)

const maxLogSize = 512 * 1024

var (
	mu      sync.Mutex
	dirPath string
	files   = map[string]*os.File{}
)

func logDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "AmneziaWGSplit")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

func cachedDir() (string, error) {
	if dirPath != "" {
		return dirPath, nil
	}
	d, err := logDir()
	if err != nil {
		return "", err
	}
	dirPath = d
	return d, nil
}

func trimLogFile(p string) {
	if b, err := os.ReadFile(p); err == nil && len(b) > maxLogSize {
		_ = os.WriteFile(p, b[len(b)-maxLogSize/2:], 0600)
	}
}

// appendFile writes line to name, keeping the file handle open between calls
// so hot log paths do not pay open/close syscalls per line.
func appendFile(name, line string) {
	mu.Lock()
	defer mu.Unlock()
	dir, err := cachedDir()
	if err != nil {
		return
	}
	p := filepath.Join(dir, name)
	f := files[name]
	if f != nil {
		if info, err := f.Stat(); err == nil && info.Size() > maxLogSize {
			_ = f.Close()
			delete(files, name)
			f = nil
			trimLogFile(p)
		}
	} else if info, err := os.Stat(p); err == nil && info.Size() > maxLogSize {
		trimLogFile(p)
	}
	if f == nil {
		f, err = os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return
		}
		files[name] = f
	}
	_, _ = f.WriteString(line)
}

// Trace appends a timestamped line to gui.log.
func Trace(tag, msg string) {
	appendFile("gui.log", fmt.Sprintf("%s [%s] %s\n", time.Now().Format("15:04:05"), tag, msg))
}

// Crash records a panic stack to crash.log and gui.log.
func Crash(tag string, r any, stack []byte) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	appendFile("crash.log", fmt.Sprintf("\n=== %s PANIC in %s ===\n%v\n%s\n", ts, tag, r, stack))
	appendFile("gui.log", fmt.Sprintf("%s [crash] %s: %v\n", ts, tag, r))
}

// Guard is used as `defer diag.Guard("name")` to turn a goroutine panic into
// a logged error instead of terminating the entire GUI process.
func Guard(tag string) {
	if r := recover(); r != nil {
		Crash(tag, r, debug.Stack())
	}
}
