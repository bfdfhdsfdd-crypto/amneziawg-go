// Package router implements process- and country-based split tunneling.
package router

import (
	"net/netip"
	"path/filepath"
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

func matchProcess(procPath string, rules []string) bool {
	if procPath == "" {
		return false
	}
	p := normalizePath(procPath)
	base := filepath.Base(p)
	for _, r := range rules {
		rule := normalizePath(r)
		if rule == "" {
			continue
		}
		if strings.HasSuffix(rule, "\\") {
			if strings.HasPrefix(p, rule) {
				return true
			}
			continue
		}
		if p == rule || base == rule {
			return true
		}
	}
	return false
}

func matchCountry(code string, rules []string) bool {
	code = strings.ToUpper(code)
	for _, r := range rules {
		if strings.EqualFold(r, code) {
			return true
		}
	}
	return false
}

// Decide returns true if the packet to dst from procPath should go through VPN.
// isVPNServer must be true for the AmneziaWG endpoint address (always direct).
func (p Policy) Decide(dst netip.Addr, procPath string, isVPNServer bool) bool {
	if isVPNServer || !dst.IsValid() {
		return false
	}
	if p.BypassLAN && (dst.IsPrivate() || dst.IsLoopback() || dst.IsLinkLocalUnicast() ||
		dst.IsLinkLocalMulticast() || dst.IsMulticast() || dst.IsUnspecified()) {
		return false
	}
	countryVPN := p.DefaultVPN
	if p.CountryMode != ModeOff {
		code := geoip.Lookup(dst)
		hit := matchCountry(code, p.CountryRules)
		countryVPN = (p.CountryMode == ModeInclude) == hit
	}
	procVPN := p.DefaultVPN
	if p.ProcessMode != ModeOff {
		hit := matchProcess(procPath, p.ProcessRules)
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
