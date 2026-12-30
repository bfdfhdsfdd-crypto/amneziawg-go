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

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/packet"
)

const (
	afInet  = windows.AF_INET
	afInet6 = windows.AF_INET6

	GAA_FLAG_INCLUDE_GATEWAYS = 0x0080

	TCP_TABLE_OWNER_PID_ALL = 5
	UDP_TABLE_OWNER_PID     = 1

	IF_TYPE_WINTUN = 53

	// NL_DAD_STATE / NL_PREFIX_ORIGIN / NL_SUFFIX_ORIGIN values from nldef.h.
	dadStatePreferred     = 4
	prefixOriginUnchanged = 16
	suffixOriginUnchanged = 16
)

var (
	iphlpapi                   = windows.NewLazySystemDLL("iphlpapi.dll")
	procLuidToIndex            = iphlpapi.NewProc("ConvertInterfaceLuidToIndex")
	procIndexToLuid            = iphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procGetBestRoute2          = iphlpapi.NewProc("GetBestRoute2")
	procSetIpInterfaceEntry    = iphlpapi.NewProc("SetIpInterfaceEntry")
	procInitForwardEntry       = iphlpapi.NewProc("InitializeIpForwardEntry")
	procGetIpForwardEntry2     = iphlpapi.NewProc("GetIpForwardEntry2")
	procCreateIpForwardEntry2  = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2  = iphlpapi.NewProc("DeleteIpForwardEntry2")
	procInitUnicastIPAddress   = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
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

// AllAdapters enumerates all interfaces (including ones without IPv4, such as
// a freshly created WinTun adapter before ApplyRoutes assigns an address).
func AllAdapters() ([]Adapter, error) {
	var size uint32
	flags := uint32(GAA_FLAG_INCLUDE_GATEWAYS)
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, nil, &size)
	if err != nil && err != windows.ERROR_BUFFER_OVERFLOW {
		return nil, err
	}
	buf := make([]byte, size+1024)
	addr := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, addr, &size); err != nil {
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
		out = append(out, a)
	}
	return out, nil
}

// IndexFromLUID resolves an interface index directly from its LUID via IP Helper API.
func IndexFromLUID(luid uint64) (uint32, error) {
	if luid == 0 {
		return 0, fmt.Errorf("invalid zero LUID")
	}
	var index uint32
	r, _, _ := procLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
	if r == 0 && index != 0 {
		return index, nil
	}
	// Fallback to enumerating all adapters (no IPv4 requirement).
	adapters, err := AllAdapters()
	if err == nil {
		for _, a := range adapters {
			if a.LUID == luid && a.Index != 0 {
				return a.Index, nil
			}
		}
	}
	return 0, fmt.Errorf("ConvertInterfaceLuidToIndex(LUID=0x%x) failed: %w", luid, syscall.Errno(r))
}

// LUIDFromIndex resolves an interface LUID from its interface index (best effort).
func LUIDFromIndex(index uint32) uint64 {
	var luid uint64
	r, _, _ := procIndexToLuid.Call(uintptr(index), uintptr(unsafe.Pointer(&luid)))
	if r == 0 {
		return luid
	}
	return 0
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

// addrToSockaddrInet6 builds a SOCKADDR_INET union. Note that SOCKADDR_IN
// (IPv4) stores sin_addr at offset 4, while SOCKADDR_IN6 stores sin6_addr at
// offset 8. RawSockaddrInet6 mirrors SOCKADDR_IN6, so for IPv4 the address
// must be written over the Flowinfo field (offset 4), not Addr.
func addrToSockaddrInet6(ip netip.Addr) windows.RawSockaddrInet6 {
	var ret windows.RawSockaddrInet6
	if ip.Is4() {
		ret.Family = afInet
		*(*[4]byte)(unsafe.Pointer(&ret.Flowinfo)) = ip.As4()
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
	// Map LUIDs to adapter metadata so we can exclude tunnel interfaces.
	byLUID := map[uint64]Adapter{}
	byIndex := map[uint32]Adapter{}
	if all, err := AllAdapters(); err == nil {
		for _, a := range all {
			byLUID[a.LUID] = a
			byIndex[a.Index] = a
		}
	}
	type cand struct {
		row  *windows.MibIpForwardRow2
		gw   netip.Addr
		phys bool
	}
	var cands []cand
	for i := range table.Rows() {
		row := &table.Rows()[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		prefixIP, ok := sockaddrToAddr(row.DestinationPrefix.Prefix)
		if !ok || !prefixIP.IsUnspecified() {
			continue
		}
		gw, _ := sockaddrToAddr(row.NextHop)
		a, known := byLUID[row.InterfaceLuid]
		if !known {
			a = byIndex[row.InterfaceIndex]
		}
		isTunnel := a.IfType == IF_TYPE_WINTUN || (known && a.IsTunnel())
		// Only treat as physical default route if it is not a tunnel interface
		// and has a real next-hop gateway (or belongs to a known physical adapter).
		if isTunnel {
			continue
		}
		phys := gw.IsValid() && !gw.IsUnspecified()
		cands = append(cands, cand{row: row, gw: gw, phys: phys})
	}
	if len(cands) == 0 {
		return Adapter{}, netip.Addr{}, fmt.Errorf("no IPv4 default route found")
	}
	// Prefer candidates with a concrete gateway, then lowest route metric.
	best := cands[0]
	for _, c := range cands[1:] {
		if c.phys != best.phys {
			if c.phys {
				best = c
			}
			continue
		}
		if c.row.Metric < best.row.Metric {
			best = c
		}
	}
	idx := best.row.InterfaceIndex
	if a, ok := byLUID[best.row.InterfaceLuid]; ok {
		if a.IPv4.IsValid() {
			return a, best.gw, nil
		}
	}
	if a, ok := byIndex[idx]; ok && a.IPv4.IsValid() {
		return a, best.gw, nil
	}
	// Fallback: find adapter with IPv4 on this index.
	if adapters, err := Adapters(); err == nil {
		for _, a := range adapters {
			if a.Index == idx || (best.row.InterfaceLuid != 0 && a.LUID == best.row.InterfaceLuid) {
				return a, best.gw, nil
			}
		}
	}
	return Adapter{}, netip.Addr{}, fmt.Errorf("default route interface (%d) has no IPv4 address", idx)
}

func resolveLUID(luid uint64, ifaceIndex uint32) uint64 {
	if luid != 0 {
		return luid
	}
	return LUIDFromIndex(ifaceIndex)
}

// makeForwardRow builds a route row the same way wireguard-windows does:
// InitializeIpForwardEntry fills required defaults (infinite lifetimes and
// sentinel values for ignored fields). A zero-initialized row has
// ValidLifetime=0, which leaves the route present in the table (visible to
// GetIpForwardTable2) yet skipped by the forwarding lookup (GetBestRoute2).
func makeForwardRow(luid uint64, ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) windows.MibIpForwardRow2 {
	var row windows.MibIpForwardRow2
	_, _, _ = procInitForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = resolveLUID(luid, ifaceIndex)
	row.InterfaceIndex = ifaceIndex
	row.DestinationPrefix = windows.IpAddressPrefix{Prefix: addrToSockaddr(dest.Masked().Addr()), PrefixLength: uint8(dest.Bits())}
	row.NextHop = addrToSockaddr(gateway)
	row.Metric = metric
	return row
}

// AddRoute installs a persistent-in-active-store IPv4/IPv6 route.
func AddRoute(luid uint64, ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) error {
	row := makeForwardRow(luid, ifaceIndex, dest, gateway, metric)
	r, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("CreateIpForwardEntry2(%s) = %w", dest, syscall.Errno(r))
	}
	return nil
}

// DeleteRoute removes a route previously added by AddRoute.
func DeleteRoute(luid uint64, ifaceIndex uint32, dest netip.Prefix, gateway netip.Addr, metric uint32) error {
	key := makeForwardRow(luid, ifaceIndex, dest, gateway, metric)
	r, _, _ := procGetIpForwardEntry2.Call(uintptr(unsafe.Pointer(&key)))
	if r != 0 {
		return fmt.Errorf("GetIpForwardEntry2(%s) = %w", dest, syscall.Errno(r))
	}
	r, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&key)))
	if r != 0 {
		return fmt.Errorf("DeleteIpForwardEntry2(%s) = %w", dest, syscall.Errno(r))
	}
	return nil
}

// initUnicastRow applies Windows defaults via InitializeUnicastIpAddressEntry.
// Without this, PrefixOrigin/SuffixOrigin default to 0 and CreateUnicastIpAddressEntry
// fails with ERROR_INVALID_PARAMETER on newly created Wintun adapters.
func initUnicastRow(row *windows.MibUnicastIpAddressRow) {
	_, _, _ = procInitUnicastIPAddress.Call(uintptr(unsafe.Pointer(row)))
	row.PrefixOrigin = prefixOriginUnchanged
	row.SuffixOrigin = suffixOriginUnchanged
}

// AddIPAddress assigns an IP prefix to an interface.
func AddIPAddress(luid uint64, ifaceIndex uint32, prefix netip.Prefix) error {
	var row windows.MibUnicastIpAddressRow
	initUnicastRow(&row)
	row.Address = addrToSockaddrInet6(prefix.Addr())
	luid = resolveLUID(luid, ifaceIndex)
	if luid != 0 {
		row.InterfaceLuid = luid
	} else {
		row.InterfaceIndex = ifaceIndex
	}
	row.OnLinkPrefixLength = uint8(prefix.Bits())
	row.ValidLifetime = 0xffffffff
	row.PreferredLifetime = 0xffffffff
	row.DadState = dadStatePreferred
	r, _, _ := procCreateUnicastIPAddress.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 && syscall.Errno(r) != windows.ERROR_OBJECT_ALREADY_EXISTS {
		return fmt.Errorf("CreateUnicastIpAddressEntry(%s, iface=%d, luid=0x%x) = %w", prefix, ifaceIndex, luid, syscall.Errno(r))
	}
	return nil
}

// DeleteIPAddress removes an IP address from an interface.
func DeleteIPAddress(luid uint64, ifaceIndex uint32, ip netip.Addr) error {
	var row windows.MibUnicastIpAddressRow
	initUnicastRow(&row)
	row.Address = addrToSockaddrInet6(ip)
	luid = resolveLUID(luid, ifaceIndex)
	if luid != 0 {
		row.InterfaceLuid = luid
	} else {
		row.InterfaceIndex = ifaceIndex
	}
	row.OnLinkPrefixLength = 32
	r, _, _ := procDeleteUnicastIPAddress.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("DeleteUnicastIpAddressEntry(%s, iface=%d, luid=0x%x) = %w", ip, ifaceIndex, luid, syscall.Errno(r))
	}
	return nil
}

// InterfaceMetric returns the IPv4 interface metric (effective route metric adds this value).
func InterfaceMetric(luid uint64, ifaceIndex uint32) (uint32, error) {
	var row windows.MibIpInterfaceRow
	row.Family = afInet
	row.InterfaceLuid = resolveLUID(luid, ifaceIndex)
	row.InterfaceIndex = ifaceIndex
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return 0, fmt.Errorf("GetIpInterfaceEntry(iface=%d) = %w", ifaceIndex, err)
	}
	return row.Metric, nil
}

// InterfaceInfo is a snapshot of IPv4 interface parameters relevant to routing.
type InterfaceInfo struct {
	Metric               uint32
	DisableDefaultRoutes bool
	Connected            bool
	SitePrefixLength     uint32
	UseAutomaticMetric   bool
	NlMtu                uint32
}

// GetInterfaceInfo returns the IPv4 interface row for the given interface.
func GetInterfaceInfo(luid uint64, ifaceIndex uint32) (InterfaceInfo, error) {
	var row windows.MibIpInterfaceRow
	row.Family = afInet
	row.InterfaceLuid = resolveLUID(luid, ifaceIndex)
	row.InterfaceIndex = ifaceIndex
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return InterfaceInfo{}, fmt.Errorf("GetIpInterfaceEntry(iface=%d) = %w", ifaceIndex, err)
	}
	return InterfaceInfo{
		Metric:               row.Metric,
		DisableDefaultRoutes: row.DisableDefaultRoutes != 0,
		Connected:            row.Connected != 0,
		SitePrefixLength:     row.SitePrefixLength,
		UseAutomaticMetric:   row.UseAutomaticMetric != 0,
		NlMtu:                row.NlMtu,
	}, nil
}

// SetInterfaceMetric disables automatic metrics and pins the IPv4 interface metric.
// Windows ranks routes by (route metric + interface metric), so the WinTun
// adapter must own a lower metric than the physical uplink for its default
// route to win. It also clears DisableDefaultRoutes (IgnoreDefaultRoutes) so
// Windows actually consults the default route on this interface.
func SetInterfaceMetric(luid uint64, ifaceIndex uint32, metric uint32) error {
	var row windows.MibIpInterfaceRow
	row.Family = afInet
	row.InterfaceLuid = resolveLUID(luid, ifaceIndex)
	row.InterfaceIndex = ifaceIndex
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return fmt.Errorf("GetIpInterfaceEntry(iface=%d) = %w", ifaceIndex, err)
	}
	row.UseAutomaticMetric = 0
	row.Metric = metric
	row.DisableDefaultRoutes = 0
	row.SitePrefixLength = 0
	row.RouterDiscoveryBehavior = 0 // disabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = 0
	row.OtherStatefulConfigurationSupported = 0
	r, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return fmt.Errorf("SetIpInterfaceEntry(iface=%d, metric=%d) = %w", ifaceIndex, metric, syscall.Errno(r))
	}
	return nil
}

// RouteEntry is an IPv4 default route row as returned by GetIpForwardTable2.
type RouteEntry struct {
	IfaceIndex        uint32
	LUID              uint64
	NextHop           netip.Addr
	Metric            uint32
	ValidLifetime     uint32
	PreferredLifetime uint32
	Protocol          uint32
	Origin            uint32
}

// DefaultRoutes lists all IPv4 0.0.0.0/0 rows currently in the routing table.
func DefaultRoutes() ([]RouteEntry, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(afInet, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var out []RouteEntry
	for i := range table.Rows() {
		row := &table.Rows()[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ip, ok := sockaddrToAddr(row.DestinationPrefix.Prefix)
		if !ok || !ip.IsUnspecified() {
			continue
		}
		nh, _ := sockaddrToAddr(row.NextHop)
		out = append(out, RouteEntry{
			IfaceIndex:        row.InterfaceIndex,
			LUID:              row.InterfaceLuid,
			NextHop:           nh,
			Metric:            row.Metric,
			ValidLifetime:     row.ValidLifetime,
			PreferredLifetime: row.PreferredLifetime,
			Protocol:          row.Protocol,
			Origin:            row.Origin,
		})
	}
	return out, nil
}

// BestRoute asks the Windows routing engine which interface it would use for
// dst and what next hop it picked.
func BestRoute(dst netip.Addr) (ifaceIndex uint32, luid uint64, nextHop netip.Addr, err error) {
	dstSA := addrToSockaddrInet6(dst)
	var row windows.MibIpForwardRow2
	var srcSA windows.RawSockaddrInet
	r, _, _ := procGetBestRoute2.Call(
		0, 0, 0,
		uintptr(unsafe.Pointer(&dstSA)),
		0,
		uintptr(unsafe.Pointer(&row)),
		uintptr(unsafe.Pointer(&srcSA)),
	)
	if r != 0 {
		return 0, 0, netip.Addr{}, fmt.Errorf("GetBestRoute2(%s) = %w", dst, syscall.Errno(r))
	}
	nh, _ := sockaddrToAddr(row.NextHop)
	return row.InterfaceIndex, row.InterfaceLuid, nh, nil
}

// BestDefaultRoute returns the interface index owning the winning IPv4 default
// route (lowest effective metric = route metric + interface metric) and that
// effective metric.
func BestDefaultRoute() (uint32, uint32, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(afInet, &table); err != nil {
		return 0, 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	bestIdx := uint32(0)
	bestEff := ^uint32(0)
	for i := range table.Rows() {
		row := &table.Rows()[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ip, ok := sockaddrToAddr(row.DestinationPrefix.Prefix)
		if !ok || !ip.IsUnspecified() {
			continue
		}
		// Default routes are few; querying the interface metric per row is
		// cheaper than building a cache map on every status tick.
		var im uint32
		if v, err := InterfaceMetric(row.InterfaceLuid, row.InterfaceIndex); err == nil {
			im = v
		}
		eff := row.Metric + im
		if eff < bestEff {
			bestEff = eff
			bestIdx = row.InterfaceIndex
		}
	}
	if bestIdx == 0 {
		return 0, 0, fmt.Errorf("no IPv4 default route")
	}
	return bestIdx, bestEff, nil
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

// FlowKey identifies a socket for owner lookup. UDP keys carry only the local
// address and port; Dst and DstPort are zero.
type FlowKey struct {
	Proto            uint8
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
}

// Buffers reused across SocketOwners calls (ownerLoop is its only caller in
// production); ownerScanMu also guards them for tests calling concurrently.
var (
	ownerScanMu sync.Mutex
	ownerTCPBuf []byte
	ownerUDPBuf []byte
)

// SocketOwners snapshots TCP/UDP socket owner executable paths.
func SocketOwners() (map[FlowKey]string, error) {
	ownerScanMu.Lock()
	defer ownerScanMu.Unlock()
	out := make(map[FlowKey]string, 512)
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
		if cap(ownerTCPBuf) < int(size) {
			ownerTCPBuf = make([]byte, size)
		}
		buf := ownerTCPBuf[:size]
		r, _, errno := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, TCP_TABLE_OWNER_PID_ALL, 0)
		if r == 0 {
			count := binary.LittleEndian.Uint32(buf[:4])
			rows := unsafe.Slice((*tcpRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
			for _, row := range rows {
				la := ipv4FromLE(row.LocalAddr)
				ra := ipv4FromLE(row.RemoteAddr)
				lp := portFromNetOrder(row.LocalPort)
				rp := portFromNetOrder(row.RemotePort)
				k := FlowKey{Proto: packet.ProtoTCP, Src: la, Dst: ra, SrcPort: lp, DstPort: rp}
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
		if cap(ownerUDPBuf) < int(size) {
			ownerUDPBuf = make([]byte, size)
		}
		buf := ownerUDPBuf[:size]
		r, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, UDP_TABLE_OWNER_PID, 0)
		if r == 0 {
			count := binary.LittleEndian.Uint32(buf[:4])
			rows := unsafe.Slice((*udpRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
			for _, row := range rows {
				la := ipv4FromLE(row.LocalAddr)
				lp := portFromNetOrder(row.LocalPort)
				k := FlowKey{Proto: packet.ProtoUDP, Src: la, SrcPort: lp}
				out[k] = pathOf(row.OwningPID)
			}
		}
	}
	return out, nil
}

var (
	procGetProcessMemoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")
)

// processMemoryCounters mirrors PROCESS_MEMORY_COUNTERS from psapi.h.
type processMemoryCounters struct {
	cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

// ProcessMemory returns the working set size of pid in bytes, or 0 if the
// process cannot be queried.
func ProcessMemory(pid uint32) uint64 {
	if pid <= 4 {
		return 0
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var pmc processMemoryCounters
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	r, _, _ := procGetProcessMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))
	if r == 0 {
		return 0
	}
	return uint64(pmc.WorkingSetSize)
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
	if len(pathCache) > 4096 {
		pathCache = map[uint32]string{}
	}
	pathCache[pid] = p
	pathCacheMu.Unlock()
	return p
}
