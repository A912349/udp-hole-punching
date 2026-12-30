package main

// Cross-version compatibility probe for the 224c8ab key change.
//
// A node built before 224c8ab signs every envelope/keepalive frame with
// SHA256(MESH_NETWORK_TOKEN) (the old `n.key`). A node at/after 224c8ab
// verifies every frame with the destination's X25519-derived MAC key and no
// longer derives any network key at all. These tests show that the two wire
// forms are mutually unverifiable: a pre-upgrade node's PING/PONG/HELLO is
// rejected by an upgraded peer, so liveness never refreshes (only PING/PONG/
// HELLO touch lastRX; DATA fast frames deliberately do not) and the direct
// edge is declared dead after linkTimeout, failing traffic over to the
// superpeer fallback route.

import (
	"crypto/sha256"
	"net/netip"
	"testing"

	"home-udp-mesh/internal/protocol"
)

func legacyNetworkKey(token string) []byte {
	k := sha256.Sum256([]byte(token))
	return k[:]
}

// TestLegacySignedFrameRejectedByUpgradedNode feeds a node exactly what a
// pre-224c8ab peer sends: a JSON envelope signed with the network token key.
func TestLegacySignedFrameRejectedByUpgradedNode(t *testing.T) {
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), nil)
	// Directory and neighbor entry as the coordinator would have pushed them.
	n.dir[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}
	n.neighbors[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}

	ping := protocol.NewPacket("PING", idB.ID, idA.ID, map[string]any{"ping_id": "legacy"})
	encoded, err := protocol.EncodePacketReuse(ping, protocol.NewPooledMAC(legacyNetworkKey("mesh-network-token")))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.decodeWirePacket(encoded); err == nil {
		t.Fatal("upgraded node accepted a legacy network-token signed frame; expected rejection")
	} else {
		t.Logf("legacy JSON envelope rejected as expected: %v", err)
	}
}

// TestLegacyCompactKeepaliveRejectedByUpgradedNode does the same for the
// compact binary PING the keepalive loop actually sends every interval.
func TestLegacyCompactKeepaliveRejectedByUpgradedNode(t *testing.T) {
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	n := newBenchNode(idA, &benchTUN{}, netip.MustParseAddr("10.77.0.5"), nil)
	n.dir[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}
	n.neighbors[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}

	ping := protocol.NewPacket("PING", idB.ID, idA.ID, map[string]any{"ping_id": "legacy"})
	encoded, err := protocol.EncodeCompactReuse(ping, protocol.NewPooledMAC(legacyNetworkKey("mesh-network-token")))
	if err != nil {
		t.Fatal(err)
	}
	if !protocol.IsCompact(encoded) {
		t.Fatal("expected compact frame")
	}
	if _, _, err := n.decodeWirePacket(encoded); err == nil {
		t.Fatal("upgraded node accepted a legacy compact keepalive; expected rejection")
	} else {
		t.Logf("legacy compact keepalive rejected as expected: %v", err)
	}
}

// TestUpgradedFrameRejectedByLegacyNode is the mirror: the upgraded node's
// per-peer-keyed frame is unverifiable by a legacy node, which only holds the
// network key. The legacy side's decode is protocol.DecodePacketReuse with the
// network key, so this asserts the two keys simply differ.
func TestUpgradedFrameRejectedByLegacyNode(t *testing.T) {
	idA, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	_, macKey, err := protocol.PeerKeys(idA.Private, idB.Public)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(macKey) == sha256.Sum256(legacyNetworkKey("mesh-network-token")) {
		t.Fatal("per-peer MAC key collides with the legacy network key; versions would interoperate")
	}
}