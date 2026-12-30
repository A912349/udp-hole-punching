package protocol

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"testing"
)

func TestPacketRoundTripAndAuthentication(t *testing.T) {
	key := sha256.Sum256([]byte("mesh test key"))
	packet := NewPacket("DATA", "source", "destination", map[string]any{"value": "hello"})
	encoded, err := EncodePacket(packet, key[:])
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePacket(encoded, key[:])
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ID != packet.ID || decoded.Source != packet.Source || decoded.Destination != packet.Destination {
		t.Fatalf("packet changed during round trip: %#v", decoded)
	}
	encoded[len(encoded)-2] ^= 1
	if _, err = DecodePacket(encoded, key[:]); err == nil {
		t.Fatal("tampered packet was accepted")
	}
}

func TestSealedPayloadRoundTrip(t *testing.T) {
	left, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	leftKey, err := SharedKey(left.Private, right.Public)
	if err != nil {
		t.Fatal(err)
	}
	rightKey, err := SharedKey(right.Private, left.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leftKey, rightKey) {
		t.Fatal("X25519 key agreement differs by direction")
	}
	plain := []byte("end-to-end payload")
	aad := []byte(left.ID + ":" + right.ID)
	sealed, err := Seal(leftKey, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(rightKey, sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatalf("got %q, want %q", opened, plain)
	}
	fastFrame, err := SealBytes(leftKey, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	fastOpened, err := OpenBytes(rightKey, fastFrame, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fastOpened, plain) {
		t.Fatalf("fast frame got %q, want %q", fastOpened, plain)
	}
	sequence, err := NewNonceSequence()
	if err != nil {
		t.Fatal(err)
	}
	first, err := SealBytesWithSequence(mustAEAD(t, leftKey), sequence, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SealBytesWithSequence(mustAEAD(t, leftKey), sequence, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first[:12], second[:12]) {
		t.Fatal("nonce sequence reused a nonce")
	}
	var callerOwned [12]byte
	if err := sequence.NextInto(callerOwned[:]); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(second[:12], callerOwned[:]) {
		t.Fatal("NextInto reused a nonce")
	}
	sequence.counter.Store(^uint64(0))
	if err := sequence.NextInto(callerOwned[:]); err == nil {
		t.Fatal("exhausted nonce sequence was accepted")
	}
}

func mustAEAD(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	aead, err := NewAEAD(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// TestPeerKeysAreSymmetricAndDomainSeparated locks the per-peer key derivation:
// both endpoints compute the same two keys from one X25519 exchange, and the
// AEAD and MAC keys never collide with each other or with the legacy
// single-key derivation.
func TestPeerKeysAreSymmetricAndDomainSeparated(t *testing.T) {
	left, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	leftAEAD, leftMAC, err := PeerKeys(left.Private, right.Public)
	if err != nil {
		t.Fatal(err)
	}
	rightAEAD, rightMAC, err := PeerKeys(right.Private, left.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leftAEAD, rightAEAD) || !bytes.Equal(leftMAC, rightMAC) {
		t.Fatal("X25519 key agreement differs by direction")
	}
	if bytes.Equal(leftAEAD, leftMAC) {
		t.Fatal("AEAD and MAC keys must not collide")
	}
	shared, err := SharedKey(left.Private, right.Public)
	if err != nil {
		t.Fatal(err)
	}
	// The AEAD key deliberately keeps the legacy SharedKey derivation (the fast
	// path has always sealed with it); only the MAC key is new, and it must not
	// collide with either.
	if !bytes.Equal(shared, leftAEAD) {
		t.Fatal("PeerKeys AEAD key must match the SharedKey derivation")
	}
	if bytes.Equal(shared, leftMAC) {
		t.Fatal("MAC key must be domain-separated from SharedKey")
	}
}

// TestPlainEnvelopeRoundTrip covers the unauthenticated envelope form DATA
// rides in: it must round-trip, reject malformed input, and stay distinct from
// the MAC-checked form (a plain envelope carries no tag the MAC decoder needs).
func TestPlainEnvelopeRoundTrip(t *testing.T) {
	packet := NewPacket("DATA", "source", "destination", map[string]any{"value": "hello"})
	encoded, err := EncodePlainEnvelope(packet)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePlainEnvelope(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ID != packet.ID || decoded.Source != packet.Source || decoded.Destination != packet.Destination {
		t.Fatalf("packet changed during round trip: %#v", decoded)
	}
	if _, _, _, err = PeekEnvelope(encoded); err != nil {
		t.Fatalf("PeekEnvelope on a valid envelope: %v", err)
	}
	typ, src, dst, err := PeekEnvelope(encoded)
	if err != nil || typ != "DATA" || src != "source" || dst != "destination" {
		t.Fatalf("PeekEnvelope fields = %q %q %q (err %v)", typ, src, dst, err)
	}
	if _, err = DecodePlainEnvelope([]byte("{not json")); err == nil {
		t.Fatal("malformed envelope was accepted")
	}
	if _, _, _, err = PeekEnvelope([]byte("{not json")); err == nil {
		t.Fatal("malformed envelope peek was accepted")
	}
	// The MAC-checked decoder must reject the plain form: it has no tag.
	if _, err = DecodePacket(encoded, []byte("any key")); err == nil {
		t.Fatal("MAC decode accepted an untagged envelope")
	}
	// And the plain decoder must not invent a tag either: encode MAC-checked,
	// the plain decoder ignores the mac field but still validates the envelope.
	macEncoded, err := EncodePacket(packet, []byte("some mac key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodePlainEnvelope(macEncoded); err != nil {
		t.Fatalf("plain decode of a MAC-checked envelope: %v", err)
	}
}
