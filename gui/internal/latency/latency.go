// Package latency measures round-trip latency to a remote endpoint.
package latency

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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

// Measure returns the round-trip latency to ip:port in milliseconds.
// It tries ICMP echo first (works for IPv4 targets) and falls back to a TCP
// handshake probe when ICMP is filtered. Returns -1 when nothing responds.
func Measure(ip netip.Addr, port uint16) int {
	if ip.Is4() {
		if ms, err := pingICMP(ip, 1000); err == nil {
			return ms
		}
	}
	if ms, err := tcpProbe(ip, port, 1500*time.Millisecond); err == nil {
		return ms
	}
	return -1
}

func pingICMP(ip netip.Addr, timeoutMs uint32) (int, error) {
	h, _, callErr := procIcmpCreateFile.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return 0, fmt.Errorf("IcmpCreateFile: %v", callErr)
	}
	defer procIcmpCloseHandle.Call(h)

	a4 := ip.As4()
	// IPAddr is a ULONG holding the address in network byte order, which on
	// little-endian Windows means the bytes laid out as a4[0..3].
	addr := uint32(a4[0]) | uint32(a4[1])<<8 | uint32(a4[2])<<16 | uint32(a4[3])<<24
	var req [8]byte
	copy(req[:], "latency!")
	var reply [128]byte
	r, _, err := procIcmpSendEcho.Call(
		h,
		uintptr(addr),
		uintptr(unsafe.Pointer(&req[0])),
		uintptr(len(req)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeoutMs),
	)
	if r == 0 {
		return 0, fmt.Errorf("IcmpSendEcho: %v", err)
	}
	// ICMP_ECHO_REPLY: Address DWORD @0, Status DWORD @4, RoundTripTime DWORD @8.
	status := *(*uint32)(unsafe.Pointer(&reply[4]))
	if status != 0 {
		return 0, fmt.Errorf("icmp status %d", status)
	}
	rtt := *(*uint32)(unsafe.Pointer(&reply[8]))
	return int(rtt), nil
}

func tcpProbe(ip netip.Addr, port uint16, timeout time.Duration) (int, error) {
	if port == 0 {
		return 0, errors.New("no port")
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), timeout)
	elapsed := time.Since(start)
	if err != nil {
		// A fast RST to the WireGuard UDP port still proves the host is
		// reachable and gives a valid round-trip estimate.
		if errors.Is(err, windows.WSAECONNREFUSED) && elapsed < timeout {
			return int(elapsed.Milliseconds()), nil
		}
		return 0, err
	}
	_ = c.Close()
	return int(elapsed.Milliseconds()), nil
}
