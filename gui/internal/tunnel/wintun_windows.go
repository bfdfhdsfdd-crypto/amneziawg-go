//go:build windows

package tunnel

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"golang.org/x/sys/windows"
)

//go:embed wintun_amd64.dll
var wintunDLL []byte

var wintunMu sync.Mutex

// peMachine reads the COFF machine field of a PE image.
func peMachine(data []byte) uint16 {
	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return 0
	}
	peOff := int(uint32(data[0x3c]) | (uint32(data[0x3d]) << 8) | (uint32(data[0x3e]) << 16) | (uint32(data[0x3f]) << 24))
	if peOff+6 > len(data) || data[peOff] != 'P' || data[peOff+1] != 'E' {
		return 0
	}
	return uint16(data[peOff+4]) | (uint16(data[peOff+5]) << 8)
}

func expectedMachine() uint16 {
	switch runtime.GOARCH {
	case "amd64":
		return 0x8664
	case "386":
		return 0x014c
	case "arm64":
		return 0xaa64
	default:
		return 0
	}
}

// ensureWintun extracts the bundled, arch-matching wintun.dll and preloads it
// into the process. Once loaded, wintun's lazyDLL LoadLibraryEx("wintun.dll")
// resolves to this already-loaded module regardless of stray DLLs elsewhere.
func ensureWintun(logf LogFunc) (string, error) {
	wintunMu.Lock()
	defer wintunMu.Unlock()

	mach := peMachine(wintunDLL)
	if mach == 0 || mach != expectedMachine() {
		return "", fmt.Errorf("内置 wintun.dll 架构不匹配 (machine=0x%x, 期望 0x%x)", mach, expectedMachine())
	}

	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "AmneziaWGSplit")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("创建 wintun 目录失败: %w", err)
	}
	dst := filepath.Join(dir, "wintun.dll")

	needWrite := true
	if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, wintunDLL) {
		needWrite = false
	}
	if needWrite {
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, wintunDLL, 0644); err != nil {
			return "", fmt.Errorf("释放 wintun.dll 失败: %w", err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			// Another running instance may hold the DLL open; keep it only if valid.
			if existing, rerr := os.ReadFile(dst); rerr != nil || !bytes.Equal(existing, wintunDLL) {
				// LoadLibrary below will fail or succeed; do not abort solely on rename.
				logf("debug", "更新缓存 wintun.dll 跳过（文件可能被占用）: "+err.Error())
			}
		}
	}

	// Best-effort repair of a wrong-arch DLL sitting beside the executable.
	if exe, err := os.Executable(); err == nil {
		sideBySide := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if old, rerr := os.ReadFile(sideBySide); rerr == nil && !bytes.Equal(old, wintunDLL) {
			if werr := os.WriteFile(sideBySide, wintunDLL, 0644); werr == nil {
				logf("info", "已替换 exe 旁不匹配的 wintun.dll（原 machine=0x"+fmt.Sprintf("%x", peMachine(old))+"）")
			}
		}
	}

	h, err := windows.LoadLibraryEx(dst, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
	if err != nil || h == 0 {
		return "", fmt.Errorf("加载 64 位 wintun.dll 失败 (%s): %w", dst, err)
	}

	// Preload on behalf of golang.zx2c4.com/wintun so it binds to the loaded module.
	logf("info", fmt.Sprintf("已加载内置 wintun.dll (%s, amd64, %d KB)", dst, len(wintunDLL)/1024))
	return dst, nil
}
