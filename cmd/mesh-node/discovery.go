package main

import (
	"net"
	"time"

	"home-udp-mesh/internal/protocol"
)

func symmetricScanPortPass(center, step int, visit func(port int) bool) bool {
	first := center % step
	if first < 0 {
		first += step
	}
	if first == 0 {
		first = step
	}
	last := first + (maxUDPPort-first)/step*step
	if center < 1 {
		for port := first; port <= last; port += step {
			if !visit(port) {
				return false
			}
		}
		return true
	}
	beforeCenter := center - step
	if beforeCenter >= first && !visit(beforeCenter) {
		return false
	}
	for port := center + step; port <= last; port += step {
		if !visit(port) {
			return false
		}
	}
	for port := first; port < beforeCenter; port += step {
		if !visit(port) {
			return false
		}
	}
	return visit(center)
}
func (n *node) symmetricScanCancelled(cancel chan struct{}) bool {
	select {
	case <-cancel:
		return true
	default:
		return false
	}
}
func (n *node) completeSymmetricScan(peerID, sessionID string) {
	n.symmetricMu.Lock()
	defer n.symmetricMu.Unlock()

	cancel := n.symmetricScans[peerID]
	if cancel == nil || n.symmetricSessions[peerID] != sessionID {
		// A normal HELLO_ACK does not prove that the symmetric scan succeeded.
		return
	}

	delete(n.symmetricScans, peerID)
	delete(n.symmetricSessions, peerID)
	close(cancel)
	n.symmetricConnected[peerID] = true
	n.debugf("symmetric scan completed for %s", peerID[:8])
}
func payloadString(packet protocol.Packet, key string) string {
	value, _ := packet.Payload[key].(string)
	return value
}

// payloadBool reads a boolean capability flag (e.g. "aes") from a packet
// payload. The second result reports whether the key was present as a bool at
// all. A compact HELLO carries no payload and a peer predating the flag omits
// it, so a missing key must NOT be read as "aes=false": that would silently
// downgrade a peer that already negotiated AES-GCM the next time a compact
// HELLO arrives. Callers only update the cached capability when present.
func payloadBool(packet protocol.Packet, key string) (value bool, present bool) {
	value, present = packet.Payload[key].(bool)
	return value, present
}
func (n *node) sendToAddress(packet protocol.Packet, address *net.UDPAddr) {
	encoded, err := n.encodePacketForPeer(packet)
	if err != nil {
		return
	}
	conn := n.connForPeer(packet.Destination)
	if conn == nil {
		return
	}
	_, _ = conn.WriteToUDP(encoded, address)
}

// sendEnvelopeToAddress sends p as a JSON envelope (never the compact binary
// format) to address. It mirrors the format of an incoming HELLO: a JSON HELLO
// is answered with a JSON HELLO_ACK so the "aes" capability reaches a sender
// that may have restarted and lost its cached capabilities while this node
// still compact-marks it (the compact body cannot carry the flag).
func (n *node) sendEnvelopeToAddress(packet protocol.Packet, address *net.UDPAddr) {
	encoded, err := n.encodeEnvelopeFor(packet.Destination, packet)
	if err != nil {
		return
	}
	conn := n.connForPeer(packet.Destination)
	if conn == nil {
		return
	}
	_, _ = conn.WriteToUDP(encoded, address)
}
func (n *node) encodePacketForPeer(packet protocol.Packet) ([]byte, error) {
	// DATA rides without an envelope MAC: its inner payload is sealed
	// end-to-end between the two endpoints, and superpeers relay it untouched.
	switch packet.Type {
	case "DATA", "LAN_DISCOVERY":
		return protocol.EncodePlainEnvelope(packet)
	}
	if packet.TTL == protocol.DefaultTTL &&
		(packet.Type == "HELLO" || packet.Type == "HELLO_ACK") &&
		payloadString(packet, "session_id") == "" &&
		n.speaksCompactHello(packet.Destination) {
		if encoded, err := n.encodeCompactFor(packet.Destination, packet); err == nil {
			return encoded, nil
		}
	}
	return n.encodeEnvelopeFor(packet.Destination, packet)
}
func (n *node) markCompactHello(id string) {
	n.mu.Lock()
	if peer := n.neighbors[id]; peer != nil {
		peer.compactHelloUntil = time.Now().Add(compactHelloCapabilityTTL)
	}
	n.mu.Unlock()
}
