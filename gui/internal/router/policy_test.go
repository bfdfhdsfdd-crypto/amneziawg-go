package router

import (
	"net/netip"
	"testing"
)

func TestPolicyDecide(t *testing.T) {
	us := netip.MustParseAddr("8.8.8.8")
	cn := netip.MustParseAddr("114.114.114.114")
	lan := netip.MustParseAddr("192.168.1.10")
	ep := netip.MustParseAddr("203.0.113.5")
	chrome := `C:\Program Files\Google\Chrome\Application\chrome.exe`

	// Global VPN, LAN and endpoint direct
	p := DefaultPolicy()
	if !p.Decide(us, chrome, false) {
		t.Fatal("global should use VPN")
	}
	if p.Decide(lan, chrome, false) {
		t.Fatal("LAN should bypass")
	}
	if p.Decide(ep, chrome, true) {
		t.Fatal("VPN endpoint should bypass")
	}

	// Country exclude CN
	p = Preset("cn-direct")
	if p.Decide(cn, chrome, false) {
		t.Fatal("CN should be direct")
	}
	if !p.Decide(us, chrome, false) {
		t.Fatal("US should use VPN")
	}

	// Process include (only chrome)
	p = Preset("process-include")
	p.ProcessRules = []string{"chrome.exe"}
	if !p.Decide(us, chrome, false) {
		t.Fatal("chrome should use VPN")
	}
	if p.Decide(us, `C:\Windows\System32\curl.exe`, false) {
		t.Fatal("other process should be direct")
	}

	// Combined: process include chrome + country exclude CN, process first
	p = Preset("process-include")
	p.ProcessRules = []string{"chrome.exe"}
	p.CountryMode = ModeExclude
	p.CountryRules = []string{"CN"}
	p.ProcessFirst = true
	if !p.Decide(us, chrome, false) {
		t.Fatal("chrome -> US should use VPN")
	}
	if p.Decide(cn, chrome, false) {
		t.Fatal("chrome -> CN should be direct by country rule")
	}
	if p.Decide(us, `C:\app\other.exe`, false) {
		t.Fatal("other process should be direct")
	}

	// Process exclude
	p = Preset("process-exclude")
	p.ProcessRules = []string{`C:\Program Files\Steam\`}
	if p.Decide(us, `C:\Program Files\Steam\steam.exe`, false) {
		t.Fatal("Steam should bypass VPN")
	}
	if !p.Decide(us, chrome, false) {
		t.Fatal("other process should use VPN")
	}
}
