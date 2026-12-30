// Package packet provides minimal IPv4/IPv6 parsing and NAT rewriting helpers.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// Flow identifies a layer-4 connection carried inside an IP packet.
type Flow struct {
	Src     netip.Addr
	Dst     netip.Addr
	SrcPort uint16
	DstPort uint16
	Proto   uint8
	IPID    uint16
	IsIPv4  bool
}

func (f Flow) Key() string {
	return string([]byte{byte(f.Proto), boolByte(f.IsIPv4)}) + f.Src.String() + ":" + itoa(f.SrcPort) + ">" + f.Dst.String() + ":" + itoa(f.DstPort)
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func itoa(v uint16) string {
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// Parse extracts the IP header info and (when TCP/UDP/ICMP) the flow tuple.
// For ICMP, SrcPort/DstPort carry the ICMP identifier and type/code respectively.
func Parse(buf []byte) (Flow, int, error) {
	if len(buf) < 20 {
		return Flow{}, 0, errors.New("packet too short")
	}
	ver := buf[0] >> 4
	switch ver {
	case 4:
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || ihl > len(buf) {
			return Flow{}, 0, errors.New("invalid IPv4 header length")
		}
		total := int(binary.BigEndian.Uint16(buf[2:4]))
		if total < ihl || total > len(buf) {
			total = len(buf)
		}
		f := Flow{
			Src:    netip.AddrFrom4([4]byte(buf[12:16])),
			Dst:    netip.AddrFrom4([4]byte(buf[16:20])),
			Proto:  buf[9],
			IPID:   binary.BigEndian.Uint16(buf[4:6]),
			IsIPv4: true,
		}
		payload := buf[ihl:total]
		if f.Proto == ProtoTCP || f.Proto == ProtoUDP {
			if len(payload) < 4 {
				return Flow{}, ihl, errors.New("truncated L4 header")
			}
			f.SrcPort = binary.BigEndian.Uint16(payload[0:2])
			f.DstPort = binary.BigEndian.Uint16(payload[2:4])
		} else if f.Proto == ProtoICMP && len(payload) >= 4 {
			f.SrcPort = binary.BigEndian.Uint16(payload[4:6]) // identifier
			f.DstPort = uint16(payload[0])<<8 | uint16(payload[1])
		}
		return f, ihl, nil
	case 6:
		if len(buf) < 40 {
			return Flow{}, 0, errors.New("truncated IPv6 header")
		}
		payloadLen := int(binary.BigEndian.Uint16(buf[4:6]))
		end := 40 + payloadLen
		if end > len(buf) {
			end = len(buf)
		}
		f := Flow{
			Src:   netip.AddrFrom16([16]byte(buf[8:24])),
			Dst:   netip.AddrFrom16([16]byte(buf[24:40])),
			Proto: buf[6],
		}
		payload := buf[40:end]
		if f.Proto == ProtoTCP || f.Proto == ProtoUDP || f.Proto == ProtoICMPv6 {
			if len(payload) >= 4 {
				f.SrcPort = binary.BigEndian.Uint16(payload[0:2])
				f.DstPort = binary.BigEndian.Uint16(payload[2:4])
			}
		}
		return f, 40, nil
	}
	return Flow{}, 0, errors.New("unsupported IP version")
}

// sum16 accumulates the 16-bit big-endian words of b.
func sum16(b []byte) uint32 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func fold16(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// Checksum computes the RFC 1071 16-bit internet checksum.
func Checksum(b []byte) uint16 {
	return fold16(sum16(b))
}

// checksumPseudo returns the checksum over the IPv4 pseudo header
// (src, dst, zero, proto, l4 length) and l4, without allocating.
func checksumPseudo(src, dst [4]byte, proto uint8, l4 []byte) uint16 {
	sum := sum16(l4)
	sum += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(proto)
	sum += uint32(uint16(len(l4)))
	return fold16(sum)
}

func rewriteIPv4(buf []byte, addr netip.Addr, port uint16, replaceSrc bool) error {
	if len(buf) < 20 || buf[0]>>4 != 4 {
		return errors.New("not IPv4")
	}
	ihl := int(buf[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(buf[2:4]))
	if total > len(buf) || total < ihl {
		total = len(buf)
	}
	var oldSrc, oldDst [4]byte
	copy(oldSrc[:], buf[12:16])
	copy(oldDst[:], buf[16:20])
	newAddr := addr.As4()
	newSrc, newDst := oldSrc, oldDst
	if replaceSrc {
		copy(buf[12:16], newAddr[:])
		newSrc = newAddr
	} else {
		copy(buf[16:20], newAddr[:])
		newDst = newAddr
	}
	buf[10], buf[11] = 0, 0
	binary.BigEndian.PutUint16(buf[10:12], Checksum(buf[:ihl]))

	proto := buf[9]
	l4 := buf[ihl:total]
	switch proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return nil
		}
		if replaceSrc {
			binary.BigEndian.PutUint16(l4[0:2], port)
		} else {
			binary.BigEndian.PutUint16(l4[2:4], port)
		}
		l4[16], l4[17] = 0, 0
		c := checksumPseudo(newSrc, newDst, proto, l4)
		binary.BigEndian.PutUint16(l4[16:18], c)
	case ProtoUDP:
		if len(l4) < 8 {
			return nil
		}
		if replaceSrc {
			binary.BigEndian.PutUint16(l4[0:2], port)
		} else {
			binary.BigEndian.PutUint16(l4[2:4], port)
		}
		binary.BigEndian.PutUint16(l4[6:8], 0)
		c := checksumPseudo(newSrc, newDst, proto, l4)
		if c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(l4[6:8], c)
	case ProtoICMP:
		if len(l4) >= 8 {
			if replaceSrc {
				binary.BigEndian.PutUint16(l4[4:6], port) // identifier
			} else {
				binary.BigEndian.PutUint16(l4[4:6], port)
			}
			l4[2], l4[3] = 0, 0
			binary.BigEndian.PutUint16(l4[2:4], Checksum(l4))
		}
	}
	return nil
}

// RewriteIPv4SrcNAT replaces the source IP and (optionally) source port/ICMP ID.
func RewriteIPv4SrcNAT(buf []byte, newSrc netip.Addr, newSrcPort uint16) error {
	return rewriteIPv4(buf, newSrc, newSrcPort, true)
}

// RewriteIPv4DstNAT replaces the destination IP and (optionally) destination port/ICMP ID.
func RewriteIPv4DstNAT(buf []byte, newDst netip.Addr, newDstPort uint16) error {
	return rewriteIPv4(buf, newDst, newDstPort, false)
}
