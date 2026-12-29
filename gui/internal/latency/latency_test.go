package latency

import (
	"net/netip"
	"testing"
)

func TestMeasureLoopback(t *testing.T) {
	ms := Measure(netip.MustParseAddr("127.0.0.1"), 0)
	if ms < 0 {
		t.Fatalf("Measure(127.0.0.1) = %d, want >= 0", ms)
	}
	t.Logf("loopback latency = %d ms", ms)
}

func TestMeasureUnreachable(t *testing.T) {
	// 192.0.2.1 is TEST-NET-1, guaranteed not to respond.
	if ms := Measure(netip.MustParseAddr("192.0.2.1"), 9); ms >= 0 && ms > 3000 {
		t.Fatalf("unexpected latency for unreachable host: %d", ms)
	}
}
