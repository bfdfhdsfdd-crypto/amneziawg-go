package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bfdfhdsfdd-crypto/amneziawg-go/gui/internal/router"
	"golang.org/x/sys/windows"
)

const testConf = `[Interface]
PrivateKey = 4Gf3V8yQ8kK2t0bN9mZ1xR7pL5cH6sJ2dW8eF3aY9uQ=
Address = 10.8.0.2/32
DNS = 1.1.1.1
Jc = 4
Jmin = 50
Jmax = 1000

[Peer]
PublicKey = 2U8hQ9wE6rT4yI7oP1aS3dF5gH8jK0lZ9xC2vB4nM6q=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`

func TestServiceBasics(t *testing.T) {
	s := &AppService{}
	if len(s.GetCountries()) < 200 {
		t.Fatal("countries missing")
	}
	if len(s.GetPresets()) < 5 {
		t.Fatal("presets missing")
	}
	if got := s.GeoIPLookup("8.8.8.8"); !strings.Contains(got, "US") {
		t.Fatalf("GeoIPLookup = %q", got)
	}
	if got := s.GeoIPLookup("114.114.114.114"); !strings.Contains(got, "中国") {
		t.Fatalf("GeoIPLookup CN = %q", got)
	}
	if err := s.ImportConfig("unit-test-profile", testConf); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteProfile("unit-test-profile")
	found := false
	for _, p := range s.ListProfiles() {
		if p.Name == "unit-test-profile" {
			found = true
		}
	}
	if !found {
		t.Fatal("imported profile not listed")
	}
	pol, err := s.ApplyPreset("cn-direct")
	if err != nil || pol.CountryMode != router.ModeExclude {
		t.Fatalf("ApplyPreset: %v %+v", err, pol)
	}
	if err := s.SavePolicy(pol); err != nil {
		t.Fatal(err)
	}
	if s.Status().Policy.CountryMode != router.ModeExclude {
		t.Fatal("policy not persisted to status")
	}
	if len(s.GetProcesses()) == 0 {
		t.Fatal("no processes enumerated")
	}
}

func TestAdminDetection(t *testing.T) {
	s := &AppService{}
	want := windows.GetCurrentProcessToken().IsElevated()
	if got := s.IsAdmin(); got != want {
		t.Fatalf("IsAdmin() = %v, want %v", got, want)
	}
}

func TestSanitizeProfileName(t *testing.T) {
	cases := map[string]string{
		"my-server.conf":   "my-server",
		"bad/name:1*.conf": "bad_name_1",
		"  ..  ":           "profile",
		"":                 "profile",
	}
	for in, want := range cases {
		if got := sanitizeProfileName(in); got != want {
			t.Errorf("sanitizeProfileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImportExportConfigFile(t *testing.T) {
	s := &AppService{}
	dir := t.TempDir()
	src := filepath.Join(dir, "server-one.conf")
	dst := filepath.Join(dir, "exported.conf")
	if err := os.WriteFile(src, []byte(testConf), 0600); err != nil {
		t.Fatal(err)
	}
	name, err := s.ImportConfigFromFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if name != "server-one" {
		t.Fatalf("imported name = %q", name)
	}
	defer s.DeleteProfile(name)
	if err := s.ExportConfigFile(name, dst); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != testConf {
		t.Fatalf("exported content mismatch: %v", err)
	}
	content, err := s.GetProfileContent(name)
	if err != nil || content != testConf {
		t.Fatalf("GetProfileContent mismatch: %v", err)
	}
	if err := s.DuplicateProfile(name, "server-one-copy"); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteProfile("server-one-copy")
	if err := s.RenameProfile("server-one-copy", "server-one-renamed"); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteProfile("server-one-renamed")
	found := false
	for _, p := range s.ListProfiles() {
		if p.Name == "server-one-renamed" {
			found = true
		}
	}
	if !found {
		t.Fatal("renamed profile not listed")
	}
}
