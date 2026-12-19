package service

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/database64128/swgp-go/internal/wireguard"
)

func TestIsHandshakeResponse(t *testing.T) {
	response := make([]byte, wireguard.MessageLengthHandshakeResponse)
	response[0] = wireguard.MessageTypeHandshakeResponse
	if !isHandshakeResponse(response) {
		t.Fatal("did not recognize handshake response")
	}
	for _, tc := range []struct {
		name        string
		messageType byte
		size        int
	}{
		{"PeerInitiation", wireguard.MessageTypeHandshakeInitiation, wireguard.MessageLengthHandshakeInitiation},
		{"Cookie", wireguard.MessageTypeHandshakeCookieReply, wireguard.MessageLengthHandshakeCookieReply},
		{"Data", wireguard.MessageTypeData, len(response)},
		{"Short", wireguard.MessageTypeHandshakeResponse, len(response) - 1},
		{"Long", wireguard.MessageTypeHandshakeResponse, len(response) + 1},
	} {
		packet := make([]byte, tc.size)
		packet[0] = tc.messageType
		if isHandshakeResponse(packet) {
			t.Errorf("%s incorrectly classified as a handshake response", tc.name)
		}
	}
	response[1] = 1
	if isHandshakeResponse(response) {
		t.Fatal("accepted a nonzero reserved byte")
	}
}

func TestClientDeadlineAfterStop(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	addr := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	entry := &clientNatEntry{}
	c := Client{table: map[netip.AddrPort]*clientNatEntry{addr: entry}}
	// Stop replaces the session socket in state and interrupts pending reads.
	entry.state.Store(&net.UDPConn{})
	if err := socket.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	c.refreshClientDeadline(addr, socket, nil)
	// Queue a datagram so that a regression fails without waiting for the full timeout.
	if _, err := socket.WriteToUDPAddrPort([]byte{1}, addr); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, _, err := socket.ReadFromUDPAddrPort(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("late response undid shutdown deadline: %v", err)
	}
}
