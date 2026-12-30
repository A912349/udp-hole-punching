package main

import (
	"net/netip"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"
)

// TestNodeEnvelopeCodecIsPerPeer locks the zero-trust envelope layer: frames
// authenticate with the MAC key derived from the two endpoints' identity
// exchange, so a frame only decodes for the peer it was addressed to. A node
// that is not in the receiver's directory (a revoked one, or a stranger) has no
// key and its frames must be dropped.
func TestNodeEnvelopeCodecIsPerPeer(t *testing.T) {
	idA, e := protocol.NewIdentity()
	if e != nil {
		t.Fatal(e)
	}
	idB, e := protocol.NewIdentity()
	if e != nil {
		t.Fatal(e)
	}
	stranger, e := protocol.NewIdentity()
	if e != nil {
		t.Fatal(e)
	}
	var tun benchTUN
	a := newBenchNode(idA, &tun, netip.MustParseAddr("10.41.0.1"), nil)
	b := newBenchNode(idB, &tun, netip.MustParseAddr("10.41.0.2"), nil)
	// Each side knows the other through the directory, which is where the
	// receiver resolves the sender's MAC key.
	a.dir[idB.ID] = &peer{ID: idB.ID, Public: idB.Public}
	b.dir[idA.ID] = &peer{ID: idA.ID, Public: idA.Public}

	frame := protocol.NewPacket("PING", idA.ID, idB.ID, map[string]any{"frame": "one"})
	frame.Timestamp = time.Now().Unix()

	// The sender seals for the receiver with the receiver's identity-derived
	// key, and the raw protocol functions with the same derived key agree, so
	// the wire keeps one meaning across the node and tooling boundaries.
	wire, e := a.encodeEnvelopeFor(idB.ID, frame)
	if e != nil {
		t.Fatal("encodeEnvelopeFor: ", e)
	}
	macKey := benchMACKey(t, idA, idB)
	if _, e := protocol.DecodePacket(wire, macKey); e != nil {
		t.Fatalf("protocol decode of a node frame: %v", e)
	}
	plain, e := protocol.EncodePacket(frame, macKey)
	if e != nil {
		t.Fatal("EncodePacket: ", e)
	}
	if _, _, e := b.decodeWirePacket(plain); e != nil {
		t.Fatalf("node decode of a protocol frame: %v", e)
	}
	back, _, e := b.decodeWirePacket(wire)
	if e != nil || back.ID != frame.ID {
		t.Fatalf("decodeWirePacket: %v packet=%+v", e, back)
	}

	// A stranger's frame names a source the receiver has no key for: it must
	// fail even though the envelope is well-formed. This is what makes removing
	// a node from the directory (revocation) cut it off from the data plane.
	strangerFrame := protocol.NewPacket("PING", stranger.ID, idB.ID, map[string]any{})
	strangerWire, e := protocol.EncodePacket(strangerFrame, benchMACKey(t, stranger, idB))
	if e != nil {
		t.Fatal("EncodePacket stranger: ", e)
	}
	if _, _, e := b.decodeWirePacket(strangerWire); e == nil {
		t.Fatal("a frame from a node outside the directory must not decode")
	}

	// DATA rides without an envelope MAC and is authenticated by its inner seal
	// instead: the plain form must round-trip through the wire decoder, and the
	// MAC-checked decoder must reject it because it carries no tag.
	data := protocol.NewPacket("DATA", idA.ID, idB.ID, map[string]any{"sealed": map[string]any{"nonce": "x", "ciphertext": "y", "tag": "z"}})
	dataWire, e := a.encodePacketForPeer(data)
	if e != nil {
		t.Fatal("encodePacketForPeer DATA: ", e)
	}
	if dataWire[0] != '{' {
		t.Fatal("DATA must stay a JSON envelope")
	}
	if _, _, e := b.decodeWirePacket(dataWire); e != nil {
		t.Fatalf("plain DATA decode: %v", e)
	}
	if _, e := protocol.DecodePacket(dataWire, macKey); e == nil {
		t.Fatal("MAC-checked decode must reject an untagged DATA envelope")
	}
}
