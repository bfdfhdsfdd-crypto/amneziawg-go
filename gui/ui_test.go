package main

import (
	"testing"

	"github.com/wailsapp/wails/v3/pkg/fluidui"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
)

func TestFormatHelpers(t *testing.T) {
	cases := []struct {
		got, want string
	}{
		{fmtBytes(512), "512 B"},
		{fmtBytes(2048), "2.0 KB"},
		{fmtBytes(5 * 1024 * 1024), "5.0 MB"},
		{fmtUptime(59), "0m 59s"},
		{fmtUptime(3661), "1h 1m 1s"},
		{fmtSpeed(1024), "1.0 KB/s"},
		{procLabel(`C:\Program Files\App\app.exe`), "app.exe"},
		{procLabel(""), "未知进程"},
		{dash(""), "—"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestPolicyMatches(t *testing.T) {
	a := router.Preset("cn-direct")
	b := router.Preset("cn-direct")
	if !policyMatches(a, b) {
		t.Fatal("same preset should match")
	}
	b.CountryRules = []string{"TW", "MO", "HK", "CN"}
	if !policyMatches(a, b) {
		t.Fatal("rule order should not matter")
	}
	b.CountryRules = append(b.CountryRules, "US")
	if policyMatches(a, b) {
		t.Fatal("extra rule should not match")
	}
	p := router.Preset("process-include")
	p.ProcessRules = []string{"Chrome.exe"}
	q := router.Preset("process-include")
	q.ProcessRules = []string{"chrome.EXE"}
	if !policyMatches(p, q) {
		t.Fatal("process rules match case-insensitively")
	}
}

func TestRuleHelpers(t *testing.T) {
	rules := []string{"chrome.exe", `C:\app\foo.exe`}
	if !hasRule(rules, "CHROME.EXE", true) {
		t.Fatal("hasRule should be case-insensitive when asked")
	}
	removed := toggleRule(rules, "chrome.exe", true)
	if len(removed) != 1 || removed[0] != `C:\app\foo.exe` {
		t.Fatalf("toggleRule remove = %v", removed)
	}
	added := toggleRule(removed, "steam.exe", true)
	if len(added) != 2 || added[1] != "steam.exe" {
		t.Fatalf("toggleRule add = %v", added)
	}
	byName := toggleProcessRule(rules, `C:\other\CHROME.EXE`, "chrome.exe")
	if len(byName) != 1 || byName[0] != `C:\app\foo.exe` {
		t.Fatalf("toggleProcessRule by name = %v", byName)
	}
	byPath := toggleProcessRule(nil, `C:\a\b.exe`, "b.exe")
	if len(byPath) != 1 || byPath[0] != `C:\a\b.exe` {
		t.Fatalf("toggleProcessRule add = %v", byPath)
	}
}

func TestProfileSorting(t *testing.T) {
	s := &uiState{
		profiles: fluidui.NewProperty([]ProfileInfo{
			{Name: "beta", Address: "10.0.0.3", Endpoint: "c.example:1"},
			{Name: "alpha", Address: "10.0.0.2", Endpoint: "b.example:1"},
			{Name: "gamma", Address: "10.0.0.1", Endpoint: "a.example:1"},
		}),
		profilesView: fluidui.NewProperty([]ProfileInfo{}),
		testRes: fluidui.NewProperty(map[string]ProfileTestResult{
			"alpha": {LatencyMs: 80},
			"beta":  {LatencyMs: 20},
		}),
		sortKey: fluidui.NewProperty("name"),
		sortAsc: fluidui.NewProperty(true),
	}

	names := func() []string {
		var out []string
		for _, p := range s.profilesView.Get() {
			out = append(out, p.Name)
		}
		return out
	}
	check := func(want ...string) {
		t.Helper()
		got := names()
		if len(got) != len(want) {
			t.Fatalf("order = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("order = %v, want %v", got, want)
			}
		}
	}
	s.recalcProfiles()
	check("alpha", "beta", "gamma")

	s.sortKey.Set("latency")
	s.recalcProfiles()
	check("beta", "alpha", "gamma")
	s.sortAsc.Set(false)
	s.recalcProfiles()
	check("alpha", "beta", "gamma")

	s.sortKey.Set("address")
	s.sortAsc.Set(true)
	s.recalcProfiles()
	check("gamma", "alpha", "beta")
}

func TestServerPolicySyncKeepsLocalEdits(t *testing.T) {
	p := router.DefaultPolicy()
	s := &uiState{
		policy:           fluidui.NewProperty(p),
		lastServerPolicy: p,
	}
	local := p
	local.CountryRules = []string{"CN"}
	s.policy.Set(local)
	// A stale status tick must not overwrite the pending local edit.
	s.setServerPolicy(p)
	if got := s.policy.Get().CountryRules; len(got) != 1 || got[0] != "CN" {
		t.Fatalf("local edit lost: %+v", got)
	}
	// Once the service reports a changed policy it becomes the source of truth.
	server := p
	server.CountryMode = router.ModeExclude
	s.setServerPolicy(server)
	if got := s.policy.Get().CountryMode; got != router.ModeExclude {
		t.Fatalf("server policy not applied: %q", got)
	}
}
