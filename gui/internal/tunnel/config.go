// Package tunnel parses AmneziaWG .conf profiles and manages the device lifecycle.
package tunnel

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// InterfaceConfig holds [Interface] settings.
type InterfaceConfig struct {
	PrivateKey string
	Address    []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	ListenPort int
	Extra      map[string]string // AmneziaWG obfuscation keys (Jc, Jmin, S1, H1, I1, ...)
}

// PeerConfig holds one [Peer] section.
type PeerConfig struct {
	PublicKey           string
	PresharedKey        string
	Endpoint            string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
	Extra               map[string]string
}

// Config is a parsed AmneziaWG profile.
type Config struct {
	Interface InterfaceConfig
	Peers     []PeerConfig
	Name      string
}

// deviceKeys are [Interface] keys forwarded directly to UAPI in lowercase.
var deviceKeys = map[string]bool{
	"jc": true, "jmin": true, "jmax": true,
	"s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true,
	"i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
	"header_protection_key": true, "content_padding_addition": true,
	"rekey_after_time": true, "rekey_timeout": true, "reject_after_time": true,
	"keepalive_timeout": true, "max_handshake_attempts": true,
	"random_trailers": true, "disable_cookies": true,
}

// ParseConfig parses an AmneziaWG / WireGuard .conf file.
func ParseConfig(content string) (*Config, error) {
	cfg := &Config{
		Interface: InterfaceConfig{MTU: 1420, Extra: map[string]string{}},
	}
	section := ""
	for lineno, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section != "interface" && section != "peer" {
				return nil, fmt.Errorf("line %d: unknown section %q", lineno+1, section)
			}
			if section == "peer" {
				cfg.Peers = append(cfg.Peers, PeerConfig{Extra: map[string]string{}})
			}
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx < 0 {
			return nil, fmt.Errorf("line %d: expected key=value", lineno+1)
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		if section == "" {
			return nil, fmt.Errorf("line %d: key outside section", lineno+1)
		}
		if section == "interface" {
			switch key {
			case "privatekey", "private_key":
				cfg.Interface.PrivateKey = val
			case "address":
				for _, s := range splitList(val) {
					p, err := netip.ParsePrefix(s)
					if err != nil {
						return nil, fmt.Errorf("line %d: invalid Address %q: %w", lineno+1, s, err)
					}
					cfg.Interface.Address = append(cfg.Interface.Address, p)
				}
			case "dns":
				for _, s := range splitList(val) {
					a, err := netip.ParseAddr(s)
					if err != nil {
						return nil, fmt.Errorf("line %d: invalid DNS %q: %w", lineno+1, s, err)
					}
					cfg.Interface.DNS = append(cfg.Interface.DNS, a)
				}
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil || n < 576 || n > 65535 {
					return nil, fmt.Errorf("line %d: invalid MTU %q", lineno+1, val)
				}
				cfg.Interface.MTU = n
			case "listenport", "listen_port":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 || n > 65535 {
					return nil, fmt.Errorf("line %d: invalid ListenPort %q", lineno+1, val)
				}
				cfg.Interface.ListenPort = n
			default:
				if deviceKeys[key] {
					cfg.Interface.Extra[key] = val
				}
			}
		} else {
			p := &cfg.Peers[len(cfg.Peers)-1]
			switch key {
			case "publickey", "public_key":
				p.PublicKey = val
			case "presharedkey", "preshared_key":
				p.PresharedKey = val
			case "endpoint":
				p.Endpoint = val
			case "allowedips", "allowed_ips":
				for _, s := range splitList(val) {
					pref, err := netip.ParsePrefix(s)
					if err != nil {
						if a, e := netip.ParseAddr(s); e == nil {
							bits := 32
							if a.Is6() {
								bits = 128
							}
							pref = netip.PrefixFrom(a, bits)
						} else {
							return nil, fmt.Errorf("line %d: invalid AllowedIPs %q: %w", lineno+1, s, err)
						}
					}
					p.AllowedIPs = append(p.AllowedIPs, pref)
				}
			case "persistentkeepalive", "persistent_keepalive_interval":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 || n > 65535 {
					return nil, fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineno+1, val)
				}
				p.PersistentKeepalive = n
			default:
				p.Extra[key] = val
			}
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Validate checks required fields and key formats.
func (c *Config) Validate() error {
	if len(c.Interface.PrivateKey) != 44 {
		return fmt.Errorf("invalid PrivateKey: expected 44-char base64")
	}
	if len(c.Interface.Address) == 0 {
		return fmt.Errorf("Interface.Address is required")
	}
	if len(c.Peers) == 0 {
		return fmt.Errorf("at least one [Peer] is required")
	}
	for i, p := range c.Peers {
		if len(p.PublicKey) != 44 {
			return fmt.Errorf("peer %d: invalid PublicKey", i)
		}
		if p.Endpoint == "" {
			return fmt.Errorf("peer %d: Endpoint is required", i)
		}
		if _, _, err := net.SplitHostPort(p.Endpoint); err != nil {
			return fmt.Errorf("peer %d: invalid Endpoint %q: %w", i, p.Endpoint, err)
		}
	}
	return nil
}

// TunnelIPv4 returns the first IPv4 interface address.
func (c *Config) TunnelIPv4() netip.Addr {
	for _, p := range c.Interface.Address {
		if p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// ResolveEndpoints resolves all peer endpoint hostnames to IP:port strings and
// returns the distinct endpoint IPs for route exclusion.
func (c *Config) ResolveEndpoints() ([]string, []netip.Addr, error) {
	var endpoints []string
	var ips []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, p := range c.Peers {
		host, port, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			return nil, nil, err
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			endpoints = append(endpoints, net.JoinHostPort(ip.Unmap().String(), port))
			if ip.Is4() && !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
			continue
		}
		addrs, err := net.LookupIP(host)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve endpoint %q: %w", host, err)
		}
		found := false
		for _, a := range addrs {
			if v4 := a.To4(); v4 != nil {
				ip := netip.AddrFrom4([4]byte(v4))
				endpoints = append(endpoints, net.JoinHostPort(ip.String(), port))
				if !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
				found = true
				break
			}
		}
		if !found {
			return nil, nil, fmt.Errorf("endpoint %q has no IPv4 address", host)
		}
	}
	return endpoints, ips, nil
}

// normalizeKey converts a 32-byte key from Base64 (.conf format) to lowercase
// hex (UAPI format). Already-hex keys are returned unchanged.
func normalizeKey(val string) (string, error) {
	val = strings.TrimSpace(val)
	if len(val) == 64 {
		if _, err := hex.DecodeString(val); err == nil {
			return strings.ToLower(val), nil
		}
	}
	raw, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid 32-byte key (expected Base64 or hex): %q", val)
	}
	return hex.EncodeToString(raw), nil
}

// UAPI renders the config as the body of an amneziawg-go UAPI "set" operation.
// Device.IpcSet expects this body directly (without the "set=1\n" operation line
// used by IpcHandle), so no operation header is included here.
func (c *Config) UAPI() (string, error) {
	endpoints, _, err := c.ResolveEndpoints()
	if err != nil {
		return "", err
	}
	priv, err := normalizeKey(c.Interface.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private_key: %w", err)
	}
	var b strings.Builder
	b.WriteString("private_key=" + priv + "\n")
	if c.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.Interface.ListenPort)
	}
	// AmneziaWG-specific device obfuscation parameters must be set BEFORE peers
	// are created; emit them right after private_key.
	for _, k := range sortedKeys(c.Interface.Extra) {
		v := c.Interface.Extra[k]
		if k == "header_protection_key" {
			v, err = normalizeKey(v)
			if err != nil {
				return "", fmt.Errorf("header_protection_key: %w", err)
			}
		}
		b.WriteString(k + "=" + v + "\n")
	}
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		pub, err := normalizeKey(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer %d public_key: %w", i, err)
		}
		b.WriteString("public_key=" + pub + "\n")
		if p.PresharedKey != "" {
			psk, err := normalizeKey(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("peer %d preshared_key: %w", i, err)
			}
			b.WriteString("preshared_key=" + psk + "\n")
		}
		if i < len(endpoints) {
			b.WriteString("endpoint=" + endpoints[i] + "\n")
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			b.WriteString("allowed_ip=" + a.Masked().String() + "\n")
		}
	}
	return b.String(), nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
