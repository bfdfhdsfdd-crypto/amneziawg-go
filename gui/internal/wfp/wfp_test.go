//go:build windows

package wfp

import (
	"testing"
	"unsafe"
)

func TestStructLayout(t *testing.T) {
	t.Logf("filterCondition0=%d filter0=%d provider0=%d sublayer0=%d action0=%d",
		unsafe.Sizeof(filterCondition0{}), unsafe.Sizeof(filter0{}),
		unsafe.Sizeof(provider0{}), unsafe.Sizeof(sublayer0{}), unsafe.Sizeof(action0{}))
}

func TestInstall(t *testing.T) {
	g, err := Install(45000, 45999)
	if err != nil {
		t.Logf("Install error: %v", err)
		return
	}
	t.Logf("Install ok: %+v", g)
	_ = g.Close()
}
