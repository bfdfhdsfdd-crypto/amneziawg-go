package tunnel

import (
	"encoding/hex"
	"strings"
	"testing"
)

const sampleConf = `
[Interface]
PrivateKey = 4Gf3V8yQ8kK2t0bN9mZ1xR7pL5cH6sJ2dW8eF3aY9uQ=
Address = 10.8.0.2/32
DNS = 1.1.1.1
MTU = 1420
Jc = 4
Jmin = 50
Jmax = 1000
S1 = 15
H1 = 1-3

[Peer]
PublicKey = 2U8hQ9wE6rT4yI7oP1aS3dF5gH8jK0lZ9xC2vB4nM6q=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`

func TestParseAndUAPI(t *testing.T) {
	cfg, err := ParseConfig(sampleConf)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.MTU != 1420 {
		t.Fatalf("MTU = %d", cfg.Interface.MTU)
	}
	if cfg.Interface.Extra["jc"] != "4" || cfg.Interface.Extra["h1"] != "1-3" {
		t.Fatalf("missing AmneziaWG params: %+v", cfg.Interface.Extra)
	}
	if len(cfg.Peers) != 1 || cfg.Peers[0].PersistentKeepalive != 25 {
		t.Fatalf("unexpected peers: %+v", cfg.Peers)
	}
	uapi, err := cfg.UAPI()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"jc=4\n", "h1=1-3\n", "s1=15\n",
		"endpoint=203.0.113.10:51820\n", "allowed_ip=0.0.0.0/0\n",
		"persistent_keepalive_interval=25\n",
	} {
		if !strings.Contains(uapi, want) {
			t.Fatalf("UAPI missing %q:\n%s", want, uapi)
		}
	}
	if strings.HasPrefix(uapi, "set=1") {
		t.Fatal("UAPI body must not include the set=1 operation line")
	}
	if !strings.Contains(uapi, "private_key=") || strings.Contains(uapi, cfg.Interface.PrivateKey) {
		t.Fatal("private_key must be converted from Base64 to hex")
	}
	if !strings.Contains(uapi, "public_key=") || strings.Contains(uapi, cfg.Peers[0].PublicKey) {
		t.Fatal("public_key must be converted from Base64 to hex")
	}
	for _, line := range strings.Split(uapi, "\n") {
		if strings.HasPrefix(line, "private_key=") || strings.HasPrefix(line, "public_key=") {
			_, v, _ := strings.Cut(line, "=")
			if len(v) != 64 {
				t.Fatalf("UAPI key is not 64 hex chars: %s", line)
			}
			if _, err := hex.DecodeString(v); err != nil {
				t.Fatalf("UAPI key is not valid hex: %s", line)
			}
		}
	}
	// Extra keys must appear before replace_peers=true
	if strings.Index(uapi, "jc=4") > strings.Index(uapi, "replace_peers=true") {
		t.Fatal("AmneziaWG params must precede peers")
	}
}
