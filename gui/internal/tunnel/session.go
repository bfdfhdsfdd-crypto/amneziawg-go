//go:build windows

package tunnel

import (
	"fmt"
	stdlog "log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/diag"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/iphlp"
	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
)

// LogFunc receives tunnel log lines.
type LogFunc func(level string, message string)

// Session owns a running AmneziaWG device plus its split router.
type Session struct {
	Name   string
	Config *Config
	Device *device.Device
	Router *router.Router
	Tun    tun.Device
	uapi   net.Listener
	once   sync.Once
	stopCh chan struct{}

	hsSec   atomic.Int64
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
}

// TunnelStats returns the last handshake unix time (0 if none), device rx and tx bytes.
func (s *Session) TunnelStats() (hsSec int64, rx, tx uint64) {
	return s.hsSec.Load(), s.rxBytes.Load(), s.txBytes.Load()
}

var (
	logRouteMu sync.Mutex
	logRouteFn LogFunc
	stdlogOnce sync.Once
)

// logWriter forwards stdlib log lines (e.g. Wintun driver logs) to the active session.
type logWriter struct{}

func (logWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	logRouteMu.Lock()
	fn := logRouteFn
	logRouteMu.Unlock()
	if msg != "" && fn != nil {
		fn("info", "[wintun] "+msg)
	}
	return len(p), nil
}

func setLogRoute(fn LogFunc) {
	logRouteMu.Lock()
	logRouteFn = fn
	logRouteMu.Unlock()
	stdlogOnce.Do(func() {
		stdlog.SetFlags(0)
		stdlog.SetOutput(logWriter{})
	})
}

// Start creates the WinTun adapter, splits traffic, brings up the device,
// applies the AmneziaWG UAPI config and installs routes.
func Start(cfg *Config, pol router.Policy, logf LogFunc) (*Session, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string, string) {}
	}
	logger := &device.Logger{
		Verbosef: func(f string, a ...any) { logf("debug", fmt.Sprintf(f, a...)) },
		Errorf:   func(f string, a ...any) { logf("error", fmt.Sprintf(f, a...)) },
	}

	logf("info", "步骤 1/6：检查并加载 64 位 Wintun 驱动库...")
	if _, err := ensureWintun(logf); err != nil {
		return nil, err
	}

	// Route Wintun library internal logs into the GUI connection log.
	setLogRoute(logf)

	name := "amneziawg0"
	mtu := cfg.Interface.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	logf("info", fmt.Sprintf("步骤 2/6：创建 WinTun 网卡 %s (MTU %d)...", name, mtu))
	inner, err := tun.CreateTUN(name, mtu)
	if err != nil {
		setLogRoute(nil)
		return nil, fmt.Errorf("create TUN adapter (run as Administrator): %w", err)
	}
	realName, err := inner.Name()
	if err == nil && realName != "" {
		name = realName
	}
	logf("info", "WinTun 网卡已创建: "+name)

	ifaceIndex, err := findInterfaceIndex(inner)
	if err != nil {
		inner.Close()
		setLogRoute(nil)
		return nil, err
	}
	_, endpointIPs, err := cfg.ResolveEndpoints()
	if err != nil {
		inner.Close()
		setLogRoute(nil)
		return nil, fmt.Errorf("解析 Endpoint 失败: %w", err)
	}
	logf("info", fmt.Sprintf("Endpoint 解析完成: %d 个地址 (%v)", len(endpointIPs), endpointIPs))

	tunIP := cfg.TunnelIPv4()
	if !tunIP.IsValid() {
		inner.Close()
		setLogRoute(nil)
		return nil, fmt.Errorf("no IPv4 address in Interface.Address")
	}
	logf("info", fmt.Sprintf("步骤 3/6：初始化分流路由 (TUN IP %s, 接口索引 %d)...", tunIP, ifaceIndex))
	rt, err := router.New(inner, tunIP, ifaceIndex, endpointIPs, pol, logf)
	if err != nil {
		inner.Close()
		setLogRoute(nil)
		return nil, err
	}

	logf("info", "步骤 4/6：启动 AmneziaWG 设备并下发 UAPI 配置...")
	dev := device.NewDevice(rt, conn.NewDefaultBind(), logger)
	if err := dev.Up(); err != nil {
		rt.Close()
		dev.Close()
		setLogRoute(nil)
		return nil, fmt.Errorf("device.Up: %w", err)
	}
	uapiConf, err := cfg.UAPI()
	if err != nil {
		dev.Close()
		rt.Close()
		setLogRoute(nil)
		return nil, err
	}
	var uapiKeys []string
	for _, line := range strings.Split(uapiConf, "\n") {
		if k, _, ok := strings.Cut(line, "="); ok {
			uapiKeys = append(uapiKeys, k)
		}
	}
	logf("debug", "UAPI 字段: "+strings.Join(uapiKeys, ", "))
	if err := dev.IpcSet(uapiConf); err != nil {
		dev.Close()
		rt.Close()
		setLogRoute(nil)
		return nil, fmt.Errorf("apply UAPI config: %w", err)
	}

	logf("info", "步骤 5/6：配置隧道 IP、添加路由与 NAT 规则...")
	if err := rt.ApplyRoutes(); err != nil {
		dev.Close()
		rt.Close()
		setLogRoute(nil)
		return nil, err
	}

	s := &Session{
		Name:   name,
		Config: cfg,
		Device: dev,
		Router: rt,
		Tun:    inner,
		stopCh: make(chan struct{}),
	}
	// UAPI listener allows external diagnostics tools (amneziawg show).
	if l, err := ipc.UAPIListen(name); err == nil {
		s.uapi = l
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go dev.IpcHandle(c)
			}
		}()
	}
	logf("info", fmt.Sprintf("步骤 6/6：隧道 %s 已启动 (%s -> %d 个 endpoint)，正在等待握手...", name, tunIP, len(endpointIPs)))
	go s.monitorHandshake(logf)
	return s, nil
}

// monitorHandshake watches UAPI for the first completed handshake and traffic.
func (s *Session) monitorHandshake(logf LogFunc) {
	defer diag.Guard("tunnel.monitorHandshake")
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	handshook := false
	warned := false
	start := time.Now()
	lastRx, lastTx := uint64(0), uint64(0)
	lastStatLog := time.Now()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			out, err := s.Device.IpcGet()
			if err != nil {
				return
			}
			var hsSec, rx, tx uint64
			for _, line := range strings.Split(out, "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				n, _ := strconv.ParseUint(v, 10, 64)
				switch k {
				case "last_handshake_time_sec":
					if n > hsSec {
						hsSec = n
					}
				case "rx_bytes":
					rx += n
				case "tx_bytes":
					tx += n
				}
			}
			if hsSec > 0 {
				s.hsSec.Store(int64(hsSec))
			}
			s.rxBytes.Store(rx)
			s.txBytes.Store(tx)
			if !handshook && hsSec > 0 {
				handshook = true
				logf("info", fmt.Sprintf("握手成功！WireGuard 加密通道已建立 (累计接收 %s / 发送 %s)", fmtBytesHuman(rx), fmtBytesHuman(tx)))
			} else if !handshook && !warned && time.Since(start) > 15*time.Second {
				warned = true
				logf("warn", "已等待 15 秒仍未完成握手：请检查服务器 Endpoint 是否可达、本地 UDP 是否被拦截、AmneziaWG 混淆参数 (Jc/Jmin/Jmax/S1-S4/H1-H4) 是否与服务端一致")
			}
			if handshook && time.Since(lastStatLog) >= 30*time.Second {
				lastStatLog = time.Now()
				if rx != lastRx || tx != lastTx {
					lastRx, lastTx = rx, tx
					logf("info", fmt.Sprintf("隧道流量统计：累计接收 %s，累计发送 %s", fmtBytesHuman(rx), fmtBytesHuman(tx)))
				}
			}
		}
	}
}

func fmtBytesHuman(n uint64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.2f MB", float64(n)/(1024*1024))
	}
}

func findInterfaceIndex(d tun.Device) (uint32, error) {
	luidHolder, ok := d.(interface{ LUID() uint64 })
	if !ok {
		return 0, fmt.Errorf("TUN device does not expose LUID")
	}
	luid := luidHolder.LUID()
	if luid == 0 {
		return 0, fmt.Errorf("TUN device LUID is 0")
	}
	var lastErr error
	// Wintun adapter registration is asynchronous; poll up to 5s via LUID.
	for i := 0; i < 100; i++ {
		idx, err := iphlp.IndexFromLUID(luid)
		if err == nil && idx != 0 {
			return idx, nil
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	return 0, fmt.Errorf("could not resolve TUN interface index (LUID=0x%x): %v", luid, lastErr)
}

// SetPolicy updates the active split-routing policy without reconnecting.
func (s *Session) SetPolicy(p router.Policy) {
	s.Router.SetPolicy(p)
}

// Stats returns live router counters.
func (s *Session) Stats() router.Stats {
	return s.Router.Stats()
}

// Stop tears down routes, UAPI listener, device and router in safe order.
func (s *Session) Stop() {
	s.once.Do(func() {
		close(s.stopCh)
		setLogRoute(nil)
		if s.uapi != nil {
			_ = s.uapi.Close()
		}
		s.Router.ClearRoutes()
		s.Device.Close()
		_ = s.Router.Close()
	})
}

// ParseAddr helper used by GUI for quick validation.
func ParseAddr(s string) (netip.Addr, error) {
	return netip.ParseAddr(s)
}
