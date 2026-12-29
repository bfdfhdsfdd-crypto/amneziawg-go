// Package latency measures round-trip latency to a remote endpoint.
package latency

import (
	"fmt"
	"net/netip"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

const (
	probeCount    = 3
	probeTimeout  = 700 * time.Millisecond
	probeInterval = 40 * time.Millisecond
)

// Measure returns the round-trip latency to ip in milliseconds, using the
// median of up to three ICMP echo replies. It returns -1 when the host does
// not answer ICMP.
//
// A TCP handshake probe is deliberately not used as a fallback: the endpoint
// port runs WireGuard over UDP, and any local transparent proxy / TUN (Clash,
// etc.) accepts TCP connects locally in a few milliseconds, which produced
// bogus 2-7 ms readings for overseas servers.
func Measure(ip netip.Addr, _ uint16) int {
	if !ip.Is4() {
		return -1
	}
	rtts, err := pingICMP(ip, probeCount, probeTimeout, probeInterval)
	if err != nil || len(rtts) == 0 {
		return -1
	}
	sort.Ints(rtts)
	return rtts[len(rtts)/2]
}

// pingICMP sends count echo requests and returns the RTTs of successful replies.
func pingICMP(ip netip.Addr, count int, timeout, interval time.Duration) ([]int, error) {
	h, _, callErr := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return nil, fmt.Errorf("IcmpCreateFile: %v", callErr)
	}
	defer procIcmpCloseHandle.Call(h)

	a4 := ip.As4()
	// IPAddr is a ULONG holding the address in network byte order, which on
	// little-endian Windows means the bytes laid out as a4[0..3].
	addr := uint32(a4[0]) | uint32(a4[1])<<8 | uint32(a4[2])<<16 | uint32(a4[3])<<24
	var req [8]byte
	copy(req[:], "latency!")
	var reply [128]byte
	var rtts []int
	var lastErr error
	for i := 0; i < count; i++ {
		if i > 0 {
			time.Sleep(interval)
		}
		r, _, err := procIcmpSendEcho.Call(
			h,
			uintptr(addr),
			uintptr(unsafe.Pointer(&req[0])),
			uintptr(len(req)),
			0,
			uintptr(unsafe.Pointer(&reply[0])),
			uintptr(len(reply)),
			uintptr(timeout.Milliseconds()),
		)
		if r == 0 {
			lastErr = fmt.Errorf("IcmpSendEcho: %v", err)
			continue
		}
		// ICMP_ECHO_REPLY: Address DWORD @0, Status DWORD @4, RoundTripTime DWORD @8.
		status := *(*uint32)(unsafe.Pointer(&reply[4]))
		if status != 0 {
			lastErr = fmt.Errorf("icmp status %d", status)
			continue
		}
		rtt := *(*uint32)(unsafe.Pointer(&reply[8]))
		rtts = append(rtts, int(rtt))
	}
	if len(rtts) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("no icmp reply")
		}
		return nil, lastErr
	}
	return rtts, nil
}
