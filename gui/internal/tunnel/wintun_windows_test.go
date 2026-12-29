//go:build windows

package tunnel

import "testing"

func TestEmbeddedWintunArchAndLoad(t *testing.T) {
	if mach := peMachine(wintunDLL); mach != 0x8664 {
		t.Fatalf("embedded wintun.dll machine = 0x%x, want 0x8664 (x86-64)", mach)
	}
	logs := 0
	logf := func(string, string) { logs++ }
	if _, err := ensureWintun(logf); err != nil {
		t.Fatalf("ensureWintun failed: %v", err)
	}
	if logs == 0 {
		t.Fatal("expected wintun load log output")
	}
	// Idempotent second call (module already loaded).
	if _, err := ensureWintun(logf); err != nil {
		t.Fatalf("second ensureWintun failed: %v", err)
	}
}
