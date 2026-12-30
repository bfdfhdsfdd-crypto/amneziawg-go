package packet

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildUDPPacket(src, dst [4]byte, sport, dport uint16, payload string) []byte {
	b := make([]byte, 20+8+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = ProtoUDP
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:12], Checksum(b[:20]))
	l4 := b[20:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	copy(l4[8:], payload)
	// Reference pseudo header built explicitly, so checksumPseudo is checked
	// against the textbook construction.
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = ProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(l4)))
	binary.BigEndian.PutUint16(l4[6:8], Checksum(append(pseudo, l4...)))
	return b
}

func TestParseAndNATRewrite(t *testing.T) {
	tunIP := [4]byte{10, 8, 0, 2}
	physIP := [4]byte{192, 168, 1, 100}
	remote := [4]byte{8, 8, 8, 8}
	orig := buildUDPPacket(tunIP, remote, 51234, 53, "hello")
	f, ihl, err := Parse(orig)
	if err != nil || ihl != 20 {
		t.Fatalf("parse: %v ihl=%d", err, ihl)
	}
	if f.Src.String() != "10.8.0.2" || f.Dst.String() != "8.8.8.8" || f.SrcPort != 51234 || f.DstPort != 53 {
		t.Fatalf("unexpected flow: %+v", f)
	}
	if Checksum(orig[:20]) != 0 {
		t.Fatal("initial IP checksum invalid")
	}
	ext := buildUDPPacket(physIP, remote, 45001, 53, "hello")
	if err := RewriteIPv4SrcNAT(orig, netip.AddrFrom4(physIP), 45001); err != nil {
		t.Fatal(err)
	}
	for i := range orig {
		if orig[i] != ext[i] {
			t.Fatalf("NAT out mismatch at %d: got %02x want %02x", i, orig[i], ext[i])
		}
	}
	// Inbound reply arriving at physicalIP:45001 from remote:53
	reply := buildUDPPacket(remote, physIP, 53, 45001, "world")
	want := buildUDPPacket(remote, tunIP, 53, 51234, "world")
	if err := RewriteIPv4DstNAT(reply, netip.AddrFrom4(tunIP), 51234); err != nil {
		t.Fatal(err)
	}
	for i := range want {
		if reply[i] != want[i] {
			t.Fatalf("NAT in mismatch at %d: got %02x want %02x", i, reply[i], want[i])
		}
	}
}
