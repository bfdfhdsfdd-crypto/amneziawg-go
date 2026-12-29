//go:build windows

package iphlp

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestIndexLuidRoundTripAndDefaultRoute(t *testing.T) {
	all, err := AllAdapters()
	if err != nil {
		t.Fatalf("AllAdapters: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("no adapters enumerated")
	}
	checked := 0
	for _, a := range all {
		if a.LUID == 0 || a.Index == 0 {
			continue
		}
		idx, err := IndexFromLUID(a.LUID)
		if err != nil || idx != a.Index {
			t.Fatalf("IndexFromLUID(0x%x) = %d, %v; want %d", a.LUID, idx, err, a.Index)
		}
		if l := LUIDFromIndex(a.Index); l != a.LUID {
			t.Fatalf("LUIDFromIndex(%d) = 0x%x; want 0x%x", a.Index, l, a.LUID)
		}
		checked++
		if checked >= 5 {
			break
		}
	}
	if _, _, err := DefaultRoute(); err != nil {
		t.Fatalf("DefaultRoute: %v", err)
	}
}

func TestInitUnicastRowDefaults(t *testing.T) {
	var row windows.MibUnicastIpAddressRow
	initUnicastRow(&row)
	if row.PrefixOrigin != prefixOriginUnchanged || row.SuffixOrigin != suffixOriginUnchanged {
		t.Fatalf("origins = (%d, %d); want (%d, %d)", row.PrefixOrigin, row.SuffixOrigin, prefixOriginUnchanged, suffixOriginUnchanged)
	}
	if row.OnLinkPrefixLength != 255 {
		t.Fatalf("OnLinkPrefixLength = %d; want 255", row.OnLinkPrefixLength)
	}
	if row.ValidLifetime != 0xffffffff || row.PreferredLifetime != 0xffffffff {
		t.Fatalf("lifetimes = (%d, %d); want infinite", row.ValidLifetime, row.PreferredLifetime)
	}
}
