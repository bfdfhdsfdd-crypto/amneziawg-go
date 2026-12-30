// Package router implements process- and country-based split tunneling.
package router

import (
	"net/netip"
	"strings"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/geoip"
)

// RuleMode controls how a rule set is interpreted.
type RuleMode string

const (
	ModeOff     RuleMode = "off"
	ModeInclude RuleMode = "include" // only listed entries use VPN
	ModeExclude RuleMode = "exclude" // listed entries bypass VPN
)

// Policy describes the routing decision logic.
type Policy struct {
	DefaultVPN    bool           `json:"defaultVPN"` // fallback when no rule matches
	ProcessMode   RuleMode       `json:"processMode"`
	ProcessRules  []string       `json:"processRules"` // executable paths or basenames
	CountryMode   RuleMode       `json:"countryMode"`
	CountryRules  []string       `json:"countryRules"` // ISO 3166-1 alpha-2 codes
	ProcessFirst  bool           `json:"processFirst"` // true: process rules win over country rules
	BypassLAN     bool           `json:"bypassLAN"`
	CountryCounts map[string]int `json:"-"`
}

// DefaultPolicy returns a sensible initial policy (global VPN, LAN direct).
func DefaultPolicy() Policy {
	return Policy{
		DefaultVPN:   true,
		ProcessMode:  ModeOff,
		CountryMode:  ModeOff,
		ProcessFirst: true,
		BypassLAN:    true,
	}
}

// Preset returns a named policy preset.
func Preset(name string) Policy {
	p := DefaultPolicy()
	switch name {
	case "global":
		p.DefaultVPN = true
	case "direct":
		p.DefaultVPN = false
	case "cn-direct": // 国内直连，国外走 VPN
		p.DefaultVPN = true
		p.CountryMode = ModeExclude
		p.CountryRules = []string{"CN", "HK", "MO", "TW"}
	case "cn-only": // 仅国内走 VPN
		p.DefaultVPN = false
		p.CountryMode = ModeInclude
		p.CountryRules = []string{"CN", "HK", "MO", "TW"}
	case "process-include": // 仅指定进程走 VPN
		p.DefaultVPN = false
		p.ProcessMode = ModeInclude
	case "process-exclude": // 指定进程直连，其余走 VPN
		p.DefaultVPN = true
		p.ProcessMode = ModeExclude
	}
	return p
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(p, "/", "\\")
	return strings.ToLower(strings.TrimSpace(p))
}

// pathBase returns the last path segment for either Windows or POSIX separators.
func pathBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// compiledPolicy holds a Policy with its rules normalised and indexed once,
// so the per-packet decision path does no allocation and no rule scan for
// name/path rules.
type compiledPolicy struct {
	p            Policy
	procBases    map[string]struct{} // basename rules
	procExact    map[string]struct{} // full-path rules
	procPrefixes []string            // directory prefix rules (end in \)
	countryRules map[string]struct{}
}

func compilePolicy(p Policy) *compiledPolicy {
	c := &compiledPolicy{p: p}
	if p.ProcessMode != ModeOff {
		for _, r := range p.ProcessRules {
			n := normalizePath(r)
			if n == "" {
				continue
			}
			switch {
			case strings.HasSuffix(n, `\`):
				c.procPrefixes = append(c.procPrefixes, n)
			case strings.ContainsRune(n, '\\'):
				if c.procExact == nil {
					c.procExact = make(map[string]struct{})
				}
				c.procExact[n] = struct{}{}
			default:
				if c.procBases == nil {
					c.procBases = make(map[string]struct{})
				}
				c.procBases[n] = struct{}{}
			}
		}
	}
	if p.CountryMode != ModeOff {
		c.countryRules = make(map[string]struct{}, len(p.CountryRules))
		for _, r := range p.CountryRules {
			if r = strings.ToUpper(strings.TrimSpace(r)); r != "" {
				c.countryRules[r] = struct{}{}
			}
		}
	}
	return c
}

func (c *compiledPolicy) matchProcess(p, base string) bool {
	if p == "" {
		return false
	}
	if _, ok := c.procBases[base]; ok {
		return true
	}
	if _, ok := c.procExact[p]; ok {
		return true
	}
	for _, prefix := range c.procPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (c *compiledPolicy) decide(dst netip.Addr, procNorm, procBase string, isVPNServer bool) bool {
	p := &c.p
	if isVPNServer || !dst.IsValid() {
		return false
	}
	if p.BypassLAN && (dst.IsPrivate() || dst.IsLoopback() || dst.IsLinkLocalUnicast() ||
		dst.IsLinkLocalMulticast() || dst.IsMulticast() || dst.IsUnspecified()) {
		return false
	}
	countryVPN := p.DefaultVPN
	if p.CountryMode != ModeOff {
		_, hit := c.countryRules[geoip.Lookup(dst)]
		countryVPN = (p.CountryMode == ModeInclude) == hit
	}
	procVPN := p.DefaultVPN
	if p.ProcessMode != ModeOff {
		hit := c.matchProcess(procNorm, procBase)
		procVPN = (p.ProcessMode == ModeInclude) == hit
	}
	if p.ProcessMode == ModeOff {
		return countryVPN
	}
	if p.CountryMode == ModeOff {
		return procVPN
	}
	if p.ProcessFirst {
		if !procVPN {
			return false
		}
		return countryVPN
	}
	if !countryVPN {
		return false
	}
	return procVPN
}

// Decide returns true if the packet to dst from procPath should go through VPN.
// isVPNServer must be true for the AmneziaWG endpoint address (always direct).
func (p Policy) Decide(dst netip.Addr, procPath string, isVPNServer bool) bool {
	norm := normalizePath(procPath)
	return compilePolicy(p).decide(dst, norm, pathBase(norm), isVPNServer)
}
