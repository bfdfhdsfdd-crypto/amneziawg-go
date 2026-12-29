//go:build windows

// Package iphlp wraps the Windows IP Helper API for adapter discovery, route
// management and socket-to-process attribution.
package iphlp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet  = windows.AF_INET
	afInet6 = windows.AF_INET6

	GAA_FLAG_INCLUDE_GATEWAYS = 0x0080

	TCP_TABLE_OWNER_PID_ALL = 5
	UDP_TABLE_OWNER_PID     = 1

	IF_TYPE_WINTUN = 53
)

var (
	iphlpapi                   = windows.NewLazySystemDLL("iphlpapi.dll")
	procCreateIpForwardEntry2  = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2  = iphlpapi.NewProc("DeleteIpForwardEntry2")
	procCreateUnicastIPAddress = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastIPAddress = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procGetExtendedTcpTable    = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable    = iphlpapi.NewProc("GetExtendedUdpTable")
)

// Adapter describes a Windows network interface.
type Adapter struct {
	Index        uint32
	LUID         uint64
	Name         string
	FriendlyName string
	IPv4         netip.Addr
	Gateway      netip.Addr
	MTU          uint32
	IfType       uint32
}

func (a Adapter) IsTunnel() bool {
	return a.IfType == IF_TYPE_WINTUN || a.IfType == 23 /* PPP */ || a.IfType == 131 /* TAP */
}

// Adapters enumerates all adapters with IPv4 unicast addresses.
func Adapters() ([]Adapter, error) {
	var size uint32
	err := windows.GetAdaptersAddresses(afInet, GAA_FLAG_INCLUDE_GATEWAYS, 0, nil, &size)
	if err != nil && err != windows.ERROR_BUFFER_OVERFLOW {
		return nil, err
	}
	buf := make([]byte, size+1024)
	addr := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	err = windows.GetAdaptersAddresses(afInet, GAA_FLAG_INCLUDE_GATEWAYS, 0, addr, &size)
	if err != nil {
		return nil, err
	}
	var out []Adapter
	for cur := addr; cur != nil; cur = cur.Next {
		a := Adapter{
			Index:        cur.IfIndex,
			LUID:         cur.Luid,
			Name:         windows.BytePtrToString(cur.AdapterName),
			FriendlyName: windows.UTF16PtrToString(cur.FriendlyName),
			MTU:          cur.Mtu,
			IfType:       cur.IfType,
		}
		for u := cur.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && ip.Is4() {
				a.IPv4 = ip
				break
			}
		}
		for g := cur.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && ip.Is4() {
				a.Gateway = ip
				break
			}
		}
		if a.IPv4.IsValid() {
			out = append(out, a)
		}
	}
	return out, nil
}

func sockaddrToAddr(sa windows.RawSockaddrInet) (netip.Addr, bool) {
	switch sa.Family {
	case afInet:
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&sa))
		return netip.AddrFrom4(v4.Addr), true
	case afInet6:
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&sa))
		return netip.AddrFrom16(v6.Addr), true
	}
	return netip.Addr{}, false
}

func addrToSockaddr(ip netip.Addr) windows.RawSockaddrInet {
	var ret windows.RawSockaddrInet
	if ip.Is4() {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&ret))
		v4.Family = afInet
		v4.Addr = ip.As4()
	} else {
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&ret))
		v6.Family = afInet6
		v6.Addr = ip.As16()
	}
	return ret
}

func addrToSockaddrInet6(ip netip.Addr) windows.RawSockaddrInet6 {
	var ret windows.RawSockaddrInet6
	if ip.Is4() {
		ret.Family = afInet
		(*(*[4]byte)(unsafe.Pointer(&ret.Addr[0]))) = ip.As4()
	} else {
		ret.Family = afInet6
		ret.Addr = ip.As16()
	}
	return ret
}

// DefaultRoute returns the physical adapter and gateway that own the IPv4 default route.
func DefaultRoute() (Adapter, netip.Addr, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(afInet, &table); err != nil {
		return Adapter{}, netip.Addr{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var best *windows.MibIpForwardRow2
	for i := range table.Rows() {
		row := &table.Rows()[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		prefixIP, ok := sockaddrToAddr(row.DestinationPrefix.Prefix)
		if !ok || !prefixIP.IsUnspecified() {
			continue
		}
		if best == nil || row.Metric < best.Metric {
			best = row
		}
	}
	if best == nil {
		return Adapter{}, netip.Addr{}, fmt.Errorf("no IPv4 default route found")
	}
	adapters, err := Adapters()
	if err != nil {
		return Adapter{}, netip.Addr{}, err
	}
	for _, a := range adapters {
		if a.LUID == best.InterfaceLuid || a.Index == best.InterfaceIndex {
			gw, _ := sockaddrToAddr(best.NextHop)
			return a, gw, nil
		}
	}
	return Adapter{}, netip.Addr{}, fmt.Errorf("default route interface not found")
}

func makeForwardRow(ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) (windows.MibIpForwardRow2, error) {
	row := windows.MibIpForwardRow2{
		InterfaceIndex:    ifaceIndex,
		DestinationPrefix: windows.IpAddressPrefix{Prefix: addrToSockaddr(dest.Masked().Addr()), PrefixLength: uint8(dest.Bits())},
		NextHop:           addrToSockaddr(gateway),
		Metric:            metric,
		Protocol:          windows.MIB_IPPROTO_NT_STATIC,
		Origin:            windows.NlroManual,
	}
	adapters, err := Adapters()
	if err == nil {
		for _, a := range adapters {
			if a.Index == ifaceIndex {
				row.InterfaceLuid = a.LUID
				break
			}
		}
	}
	return row, nil
}

// AddRoute installs a persistent-in-active-store IPv4/IPv6 route.
func AddRoute(ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) error {
	row, err := makeForwardRow(ifaceIndex, dest, gateway, metric)
	if err != nil {
		return err
	}
	r, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("CreateIpForwardEntry2(%s) = %w", dest, syscall.Errno(r))
	}
	return nil
}

// DeleteRoute removes a route previously added by AddRoute.
func DeleteRoute(ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) error {
	row, err := makeForwardRow(ifaceIndex, dest, gateway, metric)
	if err != nil {
		return err
	}
	r, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("DeleteIpForwardEntry2(%s) = %w", dest, syscall.Errno(r))
	}
	return nil
}

// AddIPAddress assigns an IP prefix to an interface.
func AddIPAddress(ifaceIndex uint32, prefix netip.Prefix) error {
	var row windows.MibUnicastIpAddressRow
	row.Address = addrToSockaddrInet6(prefix.Addr())
	row.InterfaceIndex = ifaceIndex
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.ValidLifetime = 0xffffffff
	row.PreferredLifetime = 0xffffffff
	adapters, err := Adapters()
	if err == nil {
		for _, a := range adapters {
			if a.Index == ifaceIndex {
				row.InterfaceLuid = a.LUID
				break
			}
		}
	}
	r, _, _ := procCreateUnicastIPAddress.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s) = %w", prefix, syscall.Errno(r))
	}
	return nil
}

// DeleteIPAddress removes an IP address from an interface.
func DeleteIPAddress(ifaceIndex uint32, ip netip.Addr) error {
	var row windows.MibUnicastIpAddressRow
	row.Address = addrToSockaddrInet6(ip)
	row.InterfaceIndex = ifaceIndex
	r, _, _ := procDeleteUnicastIPAddress.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("DeleteUnicastIpAddressEntry(%s) = %w", ip, syscall.Errno(r))
	}
	return nil
}

// --- Socket ownership ---

type tcpRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type udpRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

func ipv4FromLE(v uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func portFromNetOrder(v uint32) uint16 {
	return uint16(v>>8 | v<<8)
}

// SocketOwners snapshots TCP/UDP socket owner executable paths.
// Keys: "tcp:localIP:localPort:remoteIP:remotePort" and "udp:localIP:localPort".
func SocketOwners() (map[string]string, error) {
	out := make(map[string]string, 512)
	cache := map[uint32]string{}
	pathOf := func(pid uint32) string {
		if p, ok := cache[pid]; ok {
			return p
		}
		p := ProcessPath(pid)
		cache[pid] = p
		return p
	}

	// TCP IPv4
	size := uint32(0)
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, TCP_TABLE_OWNER_PID_ALL, 0)
	if size > 0 {
		buf := make([]byte, size)
		r, _, errno := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, TCP_TABLE_OWNER_PID_ALL, 0)
		if r == 0 {
			count := binary.LittleEndian.Uint32(buf[:4])
			rows := unsafe.Slice((*tcpRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
			for _, row := range rows {
				la := ipv4FromLE(row.LocalAddr)
				ra := ipv4FromLE(row.RemoteAddr)
				lp := portFromNetOrder(row.LocalPort)
				rp := portFromNetOrder(row.RemotePort)
				k := fmt.Sprintf("tcp:%s:%d:%s:%d", la, lp, ra, rp)
				out[k] = pathOf(row.OwningPID)
			}
		} else {
			_ = errno
		}
	}

	// UDP IPv4
	size = 0
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, UDP_TABLE_OWNER_PID, 0)
	if size > 0 {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, UDP_TABLE_OWNER_PID, 0)
		if r == 0 {
			count := binary.LittleEndian.Uint32(buf[:4])
			rows := unsafe.Slice((*udpRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
			for _, row := range rows {
				la := ipv4FromLE(row.LocalAddr)
				lp := portFromNetOrder(row.LocalPort)
				k := fmt.Sprintf("udp:%s:%d", la, lp)
				out[k] = pathOf(row.OwningPID)
			}
		}
	}
	return out, nil
}

var (
	pathCacheMu sync.RWMutex
	pathCache   = map[uint32]string{}
)

// ProcessPath returns the full image path of pid, caching results by PID.
func ProcessPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return "System"
	}
	pathCacheMu.RLock()
	p, ok := pathCache[pid]
	pathCacheMu.RUnlock()
	if ok {
		return p
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	p = windows.UTF16ToString(buf[:n])
	pathCacheMu.Lock()
	pathCache[pid] = p
	pathCacheMu.Unlock()
	return p
}
