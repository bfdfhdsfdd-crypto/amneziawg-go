//go:build windows

package router

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/diag"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/iphlp"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/packet"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/rawsock"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/wfp"
)

const (
	NATPortStart        = 45000
	NATPortEnd          = 45999
	TunnelMetric        = 0
	EndpointRouteMetric = 0
	natTimeout          = 90 * time.Second
	maxDecisions        = 40
)

// Decision is a recent routing choice shown in the GUI.
type Decision struct {
	Time    string `json:"time"`
	Process string `json:"process"`
	Dest    string `json:"dest"`
	Proto   string `json:"proto"`
	Country string `json:"country"`
	VPN     bool   `json:"vpn"`
	Bytes   int    `json:"bytes"`
}

// LinkInfo summarizes tunnel / physical interface state for the GUI.
type LinkInfo struct {
	InterfaceIndex        uint32 `json:"interfaceIndex"`
	InterfaceMetric       uint32 `json:"interfaceMetric"`
	PhysicalName          string `json:"physicalName"`
	PhysicalIP            string `json:"physicalIP"`
	PhysicalGateway       string `json:"physicalGateway"`
	PhysicalMetric        uint32 `json:"physicalMetric"`
	DefaultRouteOK        bool   `json:"defaultRouteOK"`
	DefaultRouteEffective uint32 `json:"defaultRouteEffective"`
}

// Stats holds live traffic counters.
type Stats struct {
	VPNPackets    uint64 `json:"vpnPackets"`
	VPNBytes      uint64 `json:"vpnBytes"`
	DirectPackets uint64 `json:"directPackets"`
	DirectBytes   uint64 `json:"directBytes"`
	Dropped       uint64 `json:"dropped"`
	ActiveNAT     int    `json:"activeNAT"`
	OwnerEntries  int    `json:"ownerEntries"`
	GeoHit        uint64 `json:"geoHit"`
	GeoMiss       uint64 `json:"geoMiss"`
}

type natEntry struct {
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
	dstPort uint16
	extPort uint16
	proto   uint8
	last    time.Time
}

// Router wraps the WinTun device and splits outbound packets between the
// AmneziaWG tunnel and a driverless raw-socket NAT44 direct path.
type Router struct {
	inner      tun.Device
	tunIP      netip.Addr
	ifaceIndex uint32
	ifaceLUID  uint64
	physical   iphlp.Adapter
	physicalGW netip.Addr
	endpoints  map[netip.Addr]bool
	policy     atomic.Pointer[Policy]
	raw        *rawsock.Socket
	wfp        *wfp.Guard
	owners     atomic.Value // map[string]string
	natMu      sync.Mutex
	natOut     map[string]*natEntry
	natIn      map[string]*natEntry
	portCursor uint16
	writeMu    sync.Mutex
	closed     atomic.Bool
	wg         sync.WaitGroup
	stop       chan struct{}

	vpnPackets, vpnBytes       atomic.Uint64
	directPackets, directBytes atomic.Uint64
	dropped                    atomic.Uint64
	ingressPackets             atomic.Uint64
	tracedPackets              atomic.Uint64

	decMu     sync.Mutex
	decisions []Decision
}

// New creates a router around an existing WinTun device.
// It discovers the physical uplink, opens the raw direct socket, and installs
// WFP stack-reply suppression. Call ApplyRoutes after device.NewDevice/Up.
func New(inner tun.Device, tunIP netip.Addr, ifaceIndex uint32, endpoints []netip.Addr, pol Policy, logf ...func(level, msg string)) (*Router, error) {
	diag.Trace("router", "New: start")
	phys, gw, err := iphlp.DefaultRoute()
	if err != nil {
		diag.Trace("router", "New: DefaultRoute failed: "+err.Error())
		return nil, fmt.Errorf("discover physical default route: %w", err)
	}
	diag.Trace("router", fmt.Sprintf("New: DefaultRoute=%s gw=%s", phys.IPv4, gw))
	if !phys.IPv4.IsValid() {
		return nil, fmt.Errorf("physical adapter has no IPv4 address")
	}
	raw, err := rawsock.Open(phys.IPv4, phys.Index)
	if err != nil {
		diag.Trace("router", "New: rawsock.Open failed: "+err.Error())
		return nil, err
	}
	diag.Trace("router", "New: rawsock.Open ok")
	// WFP only suppresses stack-generated RST / ICMP unreachable for NAT ports.
	// Disabled by default until verified stable; enable with AWG_ENABLE_WFP=1.
	var guard *wfp.Guard
	if os.Getenv("AWG_ENABLE_WFP") == "1" {
		diag.Trace("wfp", "New: Install start")
		guard, err = wfp.Install(NATPortStart, NATPortEnd)
		if err != nil {
			diag.Trace("wfp", "New: Install failed: "+err.Error())
			if len(logf) > 0 && logf[0] != nil {
				logf[0]("warn", "WFP 规则安装失败（直连仍可用，部分 TCP 连接可能收到 RST）: "+err.Error())
			}
			guard = nil
		} else {
			diag.Trace("wfp", "New: Install ok")
		}
	}
	var ifaceLUID uint64
	if holder, ok := inner.(interface{ LUID() uint64 }); ok {
		ifaceLUID = holder.LUID()
	}
	if ifaceLUID == 0 {
		ifaceLUID = iphlp.LUIDFromIndex(ifaceIndex)
	}
	diag.Trace("router", fmt.Sprintf("New: ifaceIndex=%d ifaceLUID=0x%x", ifaceIndex, ifaceLUID))
	diag.Trace("router", "New: refreshOwners start")
	r := &Router{
		inner:      inner,
		tunIP:      tunIP,
		ifaceIndex: ifaceIndex,
		ifaceLUID:  ifaceLUID,
		physical:   phys,
		physicalGW: gw,
		endpoints:  make(map[netip.Addr]bool, len(endpoints)),
		raw:        raw,
		wfp:        guard,
		natOut:     make(map[string]*natEntry),
		natIn:      make(map[string]*natEntry),
		portCursor: NATPortStart,
		stop:       make(chan struct{}),
	}
	for _, ep := range endpoints {
		r.endpoints[ep.Unmap()] = true
	}
	r.policy.Store(&pol)
	r.owners.Store(map[string]string{})
	r.refreshOwners()
	r.wg.Add(2)
	go r.ownerLoop()
	go r.recvLoop()
	diag.Trace("router", "New: ok")
	return r, nil
}

// ApplyRoutes assigns the tunnel IP and installs routes:
// default via WinTun, and /32 host routes to AmneziaWG endpoints via physical gateway.
func (r *Router) ApplyRoutes() error {
	diag.Trace("router", fmt.Sprintf("ApplyRoutes: start iface=%d luid=0x%x tunIP=%s gw=%s", r.ifaceIndex, r.ifaceLUID, r.tunIP, r.physicalGW))
	_ = iphlp.DeleteIPAddress(r.ifaceLUID, r.ifaceIndex, r.tunIP)
	if err := iphlp.AddIPAddress(r.ifaceLUID, r.ifaceIndex, netip.PrefixFrom(r.tunIP, 32)); err != nil {
		diag.Trace("router", "ApplyRoutes: AddIPAddress failed: "+err.Error())
		return fmt.Errorf("assign tunnel IP: %w", err)
	}
	diag.Trace("router", "ApplyRoutes: AddIPAddress ok")
	// Windows ranks routes by route metric + interface metric. Pin the WinTun
	// interface metric low so its default route beats the physical uplink.
	if err := iphlp.SetInterfaceMetric(r.ifaceLUID, r.ifaceIndex, TunnelMetric); err != nil {
		diag.Trace("router", "ApplyRoutes: SetInterfaceMetric failed: "+err.Error())
		return fmt.Errorf("set tunnel interface metric: %w", err)
	}
	diag.Trace("router", "ApplyRoutes: SetInterfaceMetric ok")
	zero := netip.IPv4Unspecified()
	if err := iphlp.AddRoute(r.ifaceLUID, r.ifaceIndex, netip.PrefixFrom(zero, 0), zero, TunnelMetric); err != nil {
		diag.Trace("router", "ApplyRoutes: AddRoute default failed: "+err.Error())
		return fmt.Errorf("add tunnel default route: %w", err)
	}
	diag.Trace("router", "ApplyRoutes: AddRoute default ok")
	for ep := range r.endpoints {
		_ = iphlp.DeleteRoute(r.physical.LUID, r.physical.Index, netip.PrefixFrom(ep, 32), r.physicalGW, EndpointRouteMetric)
		if err := iphlp.AddRoute(r.physical.LUID, r.physical.Index, netip.PrefixFrom(ep, 32), r.physicalGW, EndpointRouteMetric); err != nil {
			diag.Trace("router", "ApplyRoutes: AddRoute endpoint failed: "+err.Error())
			return fmt.Errorf("add endpoint route %s: %w", ep, err)
		}
	}
	r.traceRouteState("ApplyRoutes")
	diag.Trace("router", "ApplyRoutes: ok")
	return nil
}

// traceRouteState logs the effective interface parameters and Windows' own
// route lookup for a few public destinations, so routing failures are visible
// in gui.log.
func (r *Router) traceRouteState(tag string) {
	if ti, err := iphlp.GetInterfaceInfo(r.ifaceLUID, r.ifaceIndex); err == nil {
		diag.Trace("router", fmt.Sprintf("%s: tun iface=%d metric=%d auto=%v disableDefaultRoutes=%v connected=%v mtu=%d",
			tag, r.ifaceIndex, ti.Metric, ti.UseAutomaticMetric, ti.DisableDefaultRoutes, ti.Connected, ti.NlMtu))
	} else {
		diag.Trace("router", tag+": GetInterfaceInfo(tun) failed: "+err.Error())
	}
	if pi, err := iphlp.GetInterfaceInfo(r.physical.LUID, r.physical.Index); err == nil {
		diag.Trace("router", fmt.Sprintf("%s: phys iface=%d metric=%d disableDefaultRoutes=%v connected=%v",
			tag, r.physical.Index, pi.Metric, pi.DisableDefaultRoutes, pi.Connected))
	}
	if rows, err := iphlp.DefaultRoutes(); err == nil {
		for _, row := range rows {
			diag.Trace("router", fmt.Sprintf("%s: defaultRoute iface=%d luid=0x%x nh=%s metric=%d valid=%d pref=%d proto=%d origin=%d",
				tag, row.IfaceIndex, row.LUID, row.NextHop, row.Metric, row.ValidLifetime, row.PreferredLifetime, row.Protocol, row.Origin))
		}
	}
	if idx, eff, err := iphlp.BestDefaultRoute(); err == nil {
		diag.Trace("router", fmt.Sprintf("%s: BestDefaultRoute iface=%d eff=%d (tun=%d ok=%v)",
			tag, idx, eff, r.ifaceIndex, idx == r.ifaceIndex))
	} else {
		diag.Trace("router", tag+": BestDefaultRoute failed: "+err.Error())
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "104.251.236.113"} {
		dst := netip.MustParseAddr(s)
		if idx, luid, nh, err := iphlp.BestRoute(dst); err == nil {
			diag.Trace("router", fmt.Sprintf("%s: BestRoute(%s) -> iface=%d luid=0x%x nexthop=%s tun=%v",
				tag, s, idx, luid, nh, idx == r.ifaceIndex))
		} else {
			diag.Trace("router", tag+": BestRoute("+s+") failed: "+err.Error())
		}
	}
}

// ClearRoutes reverts routes added by ApplyRoutes.
func (r *Router) ClearRoutes() {
	zero := netip.IPv4Unspecified()
	_ = iphlp.DeleteRoute(r.ifaceLUID, r.ifaceIndex, netip.PrefixFrom(zero, 0), zero, TunnelMetric)
	for ep := range r.endpoints {
		_ = iphlp.DeleteRoute(r.physical.LUID, r.physical.Index, netip.PrefixFrom(ep, 32), r.physicalGW, EndpointRouteMetric)
	}
	_ = iphlp.DeleteIPAddress(r.ifaceLUID, r.ifaceIndex, r.tunIP)
}

// SetPolicy atomically replaces the active routing policy.
func (r *Router) SetPolicy(p Policy) {
	r.policy.Store(&p)
}

// Policy returns the active routing policy.
func (r *Router) Policy() Policy {
	return *r.policy.Load()
}

// LinkInfo reports interface metrics and whether the WinTun default route wins.
func (r *Router) LinkInfo() LinkInfo {
	info := LinkInfo{
		InterfaceIndex:  r.ifaceIndex,
		PhysicalName:    r.physical.FriendlyName,
		PhysicalIP:      r.physical.IPv4.String(),
		PhysicalGateway: r.physicalGW.String(),
	}
	if info.PhysicalName == "" {
		info.PhysicalName = r.physical.Name
	}
	if m, err := iphlp.InterfaceMetric(r.ifaceLUID, r.ifaceIndex); err == nil {
		info.InterfaceMetric = m
	}
	if m, err := iphlp.InterfaceMetric(r.physical.LUID, r.physical.Index); err == nil {
		info.PhysicalMetric = m
	}
	if idx, eff, err := iphlp.BestDefaultRoute(); err == nil {
		info.DefaultRouteEffective = eff
		info.DefaultRouteOK = idx == r.ifaceIndex
	}
	return info
}

// RecentDecisions returns a snapshot of recent packet decisions (oldest first).
func (r *Router) RecentDecisions() []Decision {
	r.decMu.Lock()
	defer r.decMu.Unlock()
	out := make([]Decision, len(r.decisions))
	copy(out, r.decisions)
	return out
}

func protoLabel(p uint8) string {
	switch p {
	case packet.ProtoTCP:
		return "TCP"
	case packet.ProtoUDP:
		return "UDP"
	case packet.ProtoICMP:
		return "ICMP"
	default:
		return fmt.Sprintf("IP/%d", p)
	}
}

func (r *Router) recordDecision(f packet.Flow, proc string, vpn bool, n int) {
	dest := f.Dst.String()
	if f.Proto == packet.ProtoTCP || f.Proto == packet.ProtoUDP {
		dest = fmt.Sprintf("%s:%d", f.Dst, f.DstPort)
	}
	d := Decision{
		Time:    time.Now().Format("15:04:05"),
		Process: proc,
		Dest:    dest,
		Proto:   protoLabel(f.Proto),
		Country: "",
		VPN:     vpn,
		Bytes:   n,
	}
	// Only resolve the country when a country rule might use it; geoip lookup
	// is in-memory and cheap, so always include it for diagnostics.
	d.Country = geoip.Lookup(f.Dst)
	r.decMu.Lock()
	if n := len(r.decisions); n > 0 {
		last := &r.decisions[n-1]
		if last.Process == d.Process && last.Dest == d.Dest && last.Proto == d.Proto && last.VPN == d.VPN {
			last.Time = d.Time
			last.Bytes = d.Bytes
			r.decMu.Unlock()
			return
		}
	}
	if len(r.decisions) >= maxDecisions {
		copy(r.decisions, r.decisions[1:])
		r.decisions[maxDecisions-1] = d
	} else {
		r.decisions = append(r.decisions, d)
	}
	r.decMu.Unlock()
}

// Stats returns live counters.
func (r *Router) Stats() Stats {
	r.natMu.Lock()
	active := len(r.natOut)
	r.natMu.Unlock()
	owners, _ := r.owners.Load().(map[string]string)
	hit, miss := geoStats()
	return Stats{
		VPNPackets:    r.vpnPackets.Load(),
		VPNBytes:      r.vpnBytes.Load(),
		DirectPackets: r.directPackets.Load(),
		DirectBytes:   r.directBytes.Load(),
		Dropped:       r.dropped.Load(),
		ActiveNAT:     active,
		OwnerEntries:  len(owners),
		GeoHit:        hit,
		GeoMiss:       miss,
	}
}

func geoStats() (uint64, uint64) {
	return geoip.Stats()
}

// --- tun.Device implementation ---

func (r *Router) File() *os.File { return nil }

func (r *Router) MTU() (int, error) { return r.inner.MTU() }

func (r *Router) Name() (string, error) { return r.inner.Name() }

func (r *Router) Events() <-chan tun.Event { return r.inner.Events() }

func (r *Router) BatchSize() int { return 1 }

func (r *Router) Write(bufs [][]byte, offset int) (int, error) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	return r.inner.Write(bufs, offset)
}

func (r *Router) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	diag.Trace("router", "Close: start")
	close(r.stop)
	// Unblock recvLoop (which is blocked in raw.Recv) before waiting on wg.
	err := r.raw.Close()
	r.wg.Wait()
	_ = r.wfp.Close()
	diag.Trace("router", "Close: ok")
	return err
}

// Read implements the outbound packet path: packets classified as DIRECT are
// sent through the raw NAT socket and consumed; VPN packets are returned to
// amneziawg-go for encryption.
func (r *Router) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	buf := bufs[0]
	for {
		if r.closed.Load() {
			return 0, os.ErrClosed
		}
		n, err := r.inner.Read(bufs, sizes, offset)
		if err != nil || n == 0 {
			return n, err
		}
		pkt := buf[offset : offset+sizes[0]]
		flow, ihl, err := packet.Parse(pkt)
		if err != nil || !flow.IsIPv4 {
			r.vpnPackets.Add(1)
			r.vpnBytes.Add(uint64(len(pkt)))
			return 1, nil
		}
		r.ingressPackets.Add(1)
		proc := r.ownerOf(flow)
		pol := *r.policy.Load()
		vpn := pol.Decide(flow.Dst, proc, r.endpoints[flow.Dst])
		if n := r.tracedPackets.Add(1); n <= 40 {
			diag.Trace("router", fmt.Sprintf("Read pkt#%d src=%s dst=%s proto=%s proc=%q country=%s vpn=%v len=%d",
				n, flow.Src, flow.Dst, protoLabel(flow.Proto), proc, geoip.Lookup(flow.Dst), vpn, len(pkt)))
		}
		if vpn {
			r.recordDecision(flow, proc, true, len(pkt))
			r.vpnPackets.Add(1)
			r.vpnBytes.Add(uint64(len(pkt)))
			return 1, nil
		}
		r.recordDecision(flow, proc, false, len(pkt))
		if err := r.sendDirect(pkt, flow, ihl); err == nil {
			r.directPackets.Add(1)
			r.directBytes.Add(uint64(len(pkt)))
		} else {
			r.dropped.Add(1)
			if n := r.dropped.Load(); n <= 10 {
				diag.Trace("router", "Read: sendDirect failed: "+err.Error())
			}
		}
	}
}

func (r *Router) ownerOf(f packet.Flow) string {
	owners, _ := r.owners.Load().(map[string]string)
	return owners[r.ownerKey(f)]
}

func (r *Router) ownerKey(f packet.Flow) string {
	switch f.Proto {
	case packet.ProtoTCP:
		return fmt.Sprintf("tcp:%s:%d:%s:%d", f.Src, f.SrcPort, f.Dst, f.DstPort)
	case packet.ProtoUDP:
		return fmt.Sprintf("udp:%s:%d", f.Src, f.SrcPort)
	}
	return ""
}

func (r *Router) refreshOwners() {
	m, err := iphlp.SocketOwners()
	if err != nil {
		return
	}
	r.owners.Store(m)
}

func (r *Router) ownerLoop() {
	defer r.wg.Done()
	defer diag.Guard("router.ownerLoop")
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	cleanup := time.NewTicker(10 * time.Second)
	defer cleanup.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			r.refreshOwners()
		case <-cleanup.C:
			r.expireNAT()
		}
	}
}

func (r *Router) allocPort() uint16 {
	r.natMu.Lock()
	defer r.natMu.Unlock()
	for i := 0; i < NATPortEnd-NATPortStart+1; i++ {
		port := r.portCursor
		r.portCursor++
		if r.portCursor >= NATPortEnd {
			r.portCursor = NATPortStart
		}
		used := false
		for _, e := range r.natIn {
			if e.extPort == port {
				used = true
				break
			}
		}
		if !used {
			return port
		}
	}
	return 0
}

func natOutKey(f packet.Flow) string {
	return fmt.Sprintf("%d:%s:%d:%s:%d", f.Proto, f.Src, f.SrcPort, f.Dst, f.DstPort)
}

func natInKey(proto uint8, remote netip.Addr, remotePort, extPort uint16) string {
	return fmt.Sprintf("%d:%s:%d:%d", proto, remote, remotePort, extPort)
}

func (r *Router) sendDirect(pkt []byte, f packet.Flow, ihl int) error {
	// Only TCP/UDP/ICMP can be NATed; drop others (e.g. ESP, GRE).
	if f.Proto != packet.ProtoTCP && f.Proto != packet.ProtoUDP && f.Proto != packet.ProtoICMP {
		return fmt.Errorf("unsupported direct protocol %d", f.Proto)
	}
	// Packets from sockets that were opened before the tunnel came up keep the
	// physical source address. Send them out unchanged instead of dropping.
	if f.Src == r.physical.IPv4 {
		return r.raw.Send(pkt, f.Dst)
	}
	outKey := natOutKey(f)
	r.natMu.Lock()
	e, ok := r.natOut[outKey]
	if ok {
		e.last = time.Now()
		ext := e.extPort
		r.natMu.Unlock()
		if err := packet.RewriteIPv4SrcNAT(pkt, r.physical.IPv4, ext); err != nil {
			return err
		}
		return r.raw.Send(pkt, f.Dst)
	}
	r.natMu.Unlock()

	ext := r.allocPort()
	if ext == 0 {
		return fmt.Errorf("NAT port pool exhausted")
	}
	r.natMu.Lock()
	// Re-check in case another goroutine created the mapping concurrently.
	if e, ok = r.natOut[outKey]; ok {
		e.last = time.Now()
		ext = e.extPort
	} else {
		e = &natEntry{
			srcIP: f.Src, srcPort: f.SrcPort,
			dstIP: f.Dst, dstPort: f.DstPort,
			extPort: ext, proto: f.Proto, last: time.Now(),
		}
		r.natOut[outKey] = e
		r.natIn[natInKey(f.Proto, f.Dst, f.DstPort, ext)] = e
	}
	r.natMu.Unlock()

	if err := packet.RewriteIPv4SrcNAT(pkt, r.physical.IPv4, ext); err != nil {
		return err
	}
	return r.raw.Send(pkt, f.Dst)
}

func (r *Router) recvLoop() {
	defer r.wg.Done()
	defer diag.Guard("router.recvLoop")
	for {
		pkt, err := r.raw.Recv()
		if err != nil {
			if r.closed.Load() {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		f, _, err := packet.Parse(pkt)
		if err != nil || f.Dst != r.physical.IPv4 {
			continue
		}
		var extPort, origPort uint16
		switch f.Proto {
		case packet.ProtoTCP, packet.ProtoUDP:
			extPort = f.DstPort
		case packet.ProtoICMP:
			extPort = f.DstPort // ICMP identifier
		default:
			continue
		}
		inKey := natInKey(f.Proto, f.Src, f.SrcPort, extPort)
		r.natMu.Lock()
		e, ok := r.natIn[inKey]
		if !ok {
			r.natMu.Unlock()
			continue
		}
		e.last = time.Now()
		origPort = e.srcPort
		origIP := e.srcIP
		r.natMu.Unlock()

		if err := packet.RewriteIPv4DstNAT(pkt, origIP, origPort); err != nil {
			continue
		}
		_, _ = r.Write([][]byte{pkt}, 0)
	}
}

func (r *Router) expireNAT() {
	cutoff := time.Now().Add(-natTimeout)
	r.natMu.Lock()
	defer r.natMu.Unlock()
	for k, e := range r.natOut {
		if e.last.Before(cutoff) {
			delete(r.natOut, k)
			delete(r.natIn, natInKey(e.proto, e.dstIP, e.dstPort, e.extPort))
		}
	}
}
