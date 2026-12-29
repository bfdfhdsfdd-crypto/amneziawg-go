//go:build windows

package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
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
	name := "amneziawg0"
	mtu := cfg.Interface.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	inner, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("create TUN adapter (run as Administrator): %w", err)
	}
	realName, err := inner.Name()
	if err == nil && realName != "" {
		name = realName
	}
	ifaceIndex, err := findInterfaceIndex(inner)
	if err != nil {
		inner.Close()
		return nil, err
	}
	_, endpointIPs, err := cfg.ResolveEndpoints()
	if err != nil {
		inner.Close()
		return nil, err
	}
	tunIP := cfg.TunnelIPv4()
	if !tunIP.IsValid() {
		inner.Close()
		return nil, fmt.Errorf("no IPv4 address in Interface.Address")
	}
	rt, err := router.New(inner, tunIP, ifaceIndex, endpointIPs, pol)
	if err != nil {
		inner.Close()
		return nil, err
	}
	dev := device.NewDevice(rt, conn.NewDefaultBind(), logger)
	if err := dev.Up(); err != nil {
		rt.Close()
		dev.Close()
		return nil, fmt.Errorf("device.Up: %w", err)
	}
	uapiConf, err := cfg.UAPI()
	if err != nil {
		dev.Close()
		rt.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapiConf); err != nil {
		dev.Close()
		rt.Close()
		return nil, fmt.Errorf("apply UAPI config: %w", err)
	}
	if err := rt.ApplyRoutes(); err != nil {
		dev.Close()
		rt.Close()
		return nil, err
	}
	s := &Session{
		Name:   name,
		Config: cfg,
		Device: dev,
		Router: rt,
		Tun:    inner,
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
	logf("info", fmt.Sprintf("tunnel %s up: %s -> %d endpoint(s), route mode applied", name, tunIP, len(endpointIPs)))
	return s, nil
}

func findInterfaceIndex(d tun.Device) (uint32, error) {
	luidHolder, ok := d.(interface{ LUID() uint64 })
	if !ok {
		return 0, fmt.Errorf("TUN device does not expose LUID")
	}
	for i := 0; i < 10; i++ {
		luid := luidHolder.LUID()
		adapters, err := iphlp.Adapters()
		if err == nil {
			for _, a := range adapters {
				if a.LUID == luid {
					return a.Index, nil
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, fmt.Errorf("could not resolve TUN interface index")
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
