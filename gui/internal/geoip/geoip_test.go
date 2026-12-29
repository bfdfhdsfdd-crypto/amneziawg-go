package geoip

import (
	"net/netip"
	"testing"
)

func TestLookup(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"1.2.4.8", "CN"},
		{"8.8.8.8", "US"},
		{"114.114.114.114", "CN"},
		{"223.5.5.5", "CN"},
		{"1.1.1.1", "AU"},
		{"2001:4860:4860::8888", "US"},
		{"2400:3200::1", "CN"},
	}
	for _, tc := range cases {
		got := Lookup(netip.MustParseAddr(tc.ip))
		if got != tc.want {
			t.Errorf("Lookup(%s) = %s, want %s", tc.ip, got, tc.want)
		}
	}
	if Lookup(netip.Addr{}) != "ZZ" {
		t.Error("invalid addr should be ZZ")
	}
}

func TestCountries(t *testing.T) {
	list := Countries()
	if len(list) < 200 {
		t.Fatalf("too few countries: %d", len(list))
	}
	found := false
	for _, c := range list {
		if c.Code == "CN" {
			found = true
			if c.Name != "中国" {
				t.Errorf("CN name = %s, want 中国", c.Name)
			}
		}
	}
	if !found {
		t.Error("CN not found")
	}
}
