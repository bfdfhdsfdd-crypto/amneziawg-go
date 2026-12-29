//go:build windows

package iphlp

import (
	"errors"
	"net/netip"
	"testing"
	"unsafe"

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

func TestAddrToSockaddrInet6IPv4Layout(t *testing.T) {
	ip := netip.MustParseAddr("192.168.177.2")
	sa := addrToSockaddrInet6(ip)
	// Interpret the union as SOCKADDR_IN (sin_addr at offset 4).
	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
	if v4.Family != windows.AF_INET {
		t.Fatalf("family = %d; want AF_INET", v4.Family)
	}
	want := ip.As4()
	if v4.Addr != want {
		t.Fatalf("sin_addr = %v; want %v", v4.Addr, want)
	}
	// IPv6 path still writes Addr (offset 8).
	ip6 := netip.MustParseAddr("fd00::1")
	sa6 := addrToSockaddrInet6(ip6)
	if sa6.Family != windows.AF_INET6 || sa6.Addr != ip6.As16() {
		t.Fatalf("ipv6 sockaddr mismatch: family=%d addr=%v", sa6.Family, sa6.Addr)
	}
}

func TestInterfaceMetricsAndBestDefaultRoute(t *testing.T) {
	all, err := AllAdapters()
	if err != nil {
		t.Fatalf("AllAdapters: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("no adapters")
	}
	if _, err := InterfaceMetric(all[0].LUID, all[0].Index); err != nil {
		t.Fatalf("InterfaceMetric: %v", err)
	}
	idx, eff, err := BestDefaultRoute()
	if err != nil {
		t.Fatalf("BestDefaultRoute: %v", err)
	}
	if idx == 0 {
		t.Fatal("BestDefaultRoute returned iface 0")
	}
	t.Logf("best default route iface=%d effective metric=%d", idx, eff)
	dst := netip.MustParseAddr("8.8.8.8")
	if bridx, luid, nh, err := BestRoute(dst); err != nil {
		t.Fatalf("BestRoute(%s): %v", dst, err)
	} else {
		t.Logf("BestRoute(%s) iface=%d luid=0x%x nexthop=%s", dst, bridx, luid, nh)
		if bridx == 0 {
			t.Fatal("BestRoute returned iface 0")
		}
	}
	if info, err := GetInterfaceInfo(all[0].LUID, all[0].Index); err != nil {
		t.Fatalf("GetInterfaceInfo: %v", err)
	} else {
		t.Logf("iface=%d metric=%d disableDefaultRoutes=%v connected=%v mtu=%d",
			all[0].Index, info.Metric, info.DisableDefaultRoutes, info.Connected, info.NlMtu)
	}
}

func TestMakeForwardRowInitialized(t *testing.T) {
	row := makeForwardRow(0x1234, 7, netip.MustParsePrefix("0.0.0.0/0"), netip.IPv4Unspecified(), 0)
	if row.ValidLifetime != 0xffffffff || row.PreferredLifetime != 0xffffffff {
		t.Fatalf("route lifetimes = (%d, %d); want infinite (zero-init row makes route skipped by forwarding lookup)",
			row.ValidLifetime, row.PreferredLifetime)
	}
	if row.InterfaceLuid != 0x1234 || row.InterfaceIndex != 7 {
		t.Fatalf("interface = (0x%x, %d); want (0x1234, 7)", row.InterfaceLuid, row.InterfaceIndex)
	}
	if row.DestinationPrefix.PrefixLength != 0 || row.Metric != 0 {
		t.Fatalf("dest len=%d metric=%d; want 0/0", row.DestinationPrefix.PrefixLength, row.Metric)
	}
}

func TestSetInterfaceMetricLoopback(t *testing.T) {
	const ifTypeSoftwareLoopback = 24
	all, err := AllAdapters()
	if err != nil {
		t.Fatalf("AllAdapters: %v", err)
	}
	var lo Adapter
	for _, a := range all {
		if a.IfType == ifTypeSoftwareLoopback && a.LUID != 0 && a.Index != 0 {
			lo = a
			break
		}
	}
	if lo.Index == 0 {
		t.Skip("no loopback adapter")
	}
	var orig windows.MibIpInterfaceRow
	orig.Family = afInet
	orig.InterfaceLuid = lo.LUID
	orig.InterfaceIndex = lo.Index
	if err := windows.GetIpInterfaceEntry(&orig); err != nil {
		t.Fatalf("GetIpInterfaceEntry(loopback): %v", err)
	}
	t.Logf("loopback iface=%d luid=0x%x SitePrefixLength=%d metric=%d auto=%d",
		lo.Index, lo.LUID, orig.SitePrefixLength, orig.Metric, orig.UseAutomaticMetric)
	if err := SetInterfaceMetric(lo.LUID, lo.Index, orig.Metric); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skip("requires administrator privileges")
		}
		t.Fatalf("SetInterfaceMetric(loopback): %v", err)
	}
	// Restore original state.
	orig.SitePrefixLength = 0
	r, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&orig)))
	if r != 0 {
		t.Logf("restore SetIpInterfaceEntry failed: %v", windows.Errno(r))
	}
}
