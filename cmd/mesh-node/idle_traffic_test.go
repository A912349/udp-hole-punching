package main

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

func TestHelloSkipsHealthyPeerButKeepsPing(t *testing.T) {
	id, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	neighborID, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	n := newBenchNode(id, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), conn)
	// The envelope layer authenticates per peer, so the neighbor needs a real
	// identity in the directory for the node to resolve its MAC key.
	n.dir[neighborID.ID] = &peer{ID: neighborID.ID, Public: neighborID.Public}
	neighbor := &peer{ID: neighborID.ID, Endpoint: remote.LocalAddr().String(), last: remote.LocalAddr(), lastRX: time.Now()}
	n.neighbors[neighbor.ID] = neighbor
	n.pings = make(map[string]pingProbe)
	mac := benchMACKey(t, id, neighborID)
	// A healthy peer with a KNOWN AES capability is skipped: PING must be the
	// first datagram, proving helloAll did not enqueue an unnecessary HELLO.
	n.peerAES[neighborID.ID] = false
	n.helloAll()
	// PING is still sent with no added delay. It must be the first datagram,
	// proving helloAll did not enqueue an unnecessary HELLO for a healthy peer.
	n.pingAll()
	buffer := make([]byte, 4096)
	readType := func(want string) {
		t.Helper()
		remote.SetReadDeadline(time.Now().Add(time.Second))
		size, _, err := remote.ReadFromUDP(buffer)
		if err != nil {
			t.Fatal(err)
		}
		var packet protocol.Packet
		var decodeErr error
		// A real neighbor ID lets the keepalive ride the compact binary format;
		// decode whichever form the sender picked.
		if protocol.IsCompact(buffer[:size]) {
			packet, decodeErr = protocol.DecodeCompact(buffer[:size], mac)
		} else {
			packet, decodeErr = protocol.DecodePacket(buffer[:size], mac)
		}
		if decodeErr != nil || packet.Type != want {
			t.Fatalf("packet type=%q err=%v, want %s", packet.Type, decodeErr, want)
		}
	}
	readType("PING")
	// A healthy peer whose capability is UNKNOWN (e.g. right after a restart)
	// still gets a HELLO: the capability only travels in HELLO/HELLO_ACK, and
	// skipping the peer would strand the two nodes on different cipher suites.
	delete(n.peerAES, neighborID.ID)
	n.helloAll()
	readType("HELLO")
	neighbor.lastRX = time.Now().Add(-linkTimeout - time.Second)
	n.helloAll()
	readType("HELLO")
	neighbor.lastRX = time.Time{}
	n.helloAll()
	readType("HELLO")
}

func TestConditionalTopologyDoesNotReplaceNewerPush(t *testing.T) {
	n := &node{topologyVersion: "newer", neighbors: map[string]*peer{"peer": {ID: "peer"}}}
	n.applyTopology(topology{Version: "older", Unchanged: true})
	if n.topologyVersion != "newer" || n.neighbors["peer"] == nil {
		t.Fatal("conditional response replaced an already installed topology")
	}
}
