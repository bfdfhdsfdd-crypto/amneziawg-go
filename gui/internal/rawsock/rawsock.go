//go:build windows

// Package rawsock provides a Windows raw IPv4 socket for driverless NAT44
// direct-path forwarding. Requires administrator privileges.
package rawsock

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	SIO_RCVALL  = 0x98000001
	IPPROTO_RAW = 255
	ipUnicastIf = 31
)

// Socket holds a send (IPPROTO_RAW + IP_HDRINCL) and a receive (SIO_RCVALL) socket.
type Socket struct {
	send windows.Handle
	recv windows.Handle
	buf  []byte
}

// Open binds to the physical interface's local IPv4 address.
// ifaceIndex pins the send socket to the physical interface via IP_UNICAST_IF
// (network byte order), otherwise direct packets would follow the WinTun
// default route back into the tunnel.
func Open(bindAddr netip.Addr, ifaceIndex uint32) (*Socket, error) {
	send, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw send socket: %w", err)
	}
	if err := windows.SetsockoptInt(send, windows.IPPROTO_IP, windows.IP_HDRINCL, 1); err != nil {
		windows.Closesocket(send)
		return nil, fmt.Errorf("IP_HDRINCL: %w", err)
	}
	if ifaceIndex != 0 {
		b := [4]byte{
			byte(ifaceIndex >> 24),
			byte(ifaceIndex >> 16),
			byte(ifaceIndex >> 8),
			byte(ifaceIndex),
		}
		if err := windows.Setsockopt(send, windows.IPPROTO_IP, ipUnicastIf, &b[0], 4); err != nil {
			windows.Closesocket(send)
			return nil, fmt.Errorf("IP_UNICAST_IF(iface=%d): %w", ifaceIndex, err)
		}
	}
	recv, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		windows.Closesocket(send)
		return nil, fmt.Errorf("raw recv socket: %w", err)
	}
	sa := &windows.SockaddrInet4{Addr: bindAddr.As4()}
	if err := windows.Bind(recv, sa); err != nil {
		windows.Closesocket(recv)
		windows.Closesocket(send)
		return nil, fmt.Errorf("bind raw recv socket: %w", err)
	}
	var on uint32 = 1
	var bytesReturned uint32
	if err := windows.WSAIoctl(recv, SIO_RCVALL, (*byte)(unsafe.Pointer(&on)), 4, nil, 0, &bytesReturned, nil, 0); err != nil {
		windows.Closesocket(recv)
		windows.Closesocket(send)
		return nil, fmt.Errorf("SIO_RCVALL (requires Administrator): %w", err)
	}
	return &Socket{send: send, recv: recv, buf: make([]byte, 65535)}, nil
}

// Send transmits a complete IPv4 packet with IP_HDRINCL. dst is the packet's
// final destination address (also encoded in the IP header).
func (s *Socket) Send(pkt []byte, dst netip.Addr) error {
	sa := &windows.SockaddrInet4{Addr: dst.As4()}
	return windows.Sendto(s.send, pkt, 0, sa)
}

// Recv blocks until an IPv4 packet is captured by SIO_RCVALL.
// Returns a slice owned by the Socket (valid until the next Recv).
func (s *Socket) Recv() ([]byte, error) {
	for {
		n, _, err := windows.Recvfrom(s.recv, s.buf, 0)
		if err != nil {
			return nil, err
		}
		if n < 20 || s.buf[0]>>4 != 4 {
			continue
		}
		return s.buf[:n], nil
	}
}

// Close closes both raw sockets.
func (s *Socket) Close() error {
	_ = windows.Closesocket(s.recv)
	return windows.Closesocket(s.send)
}
