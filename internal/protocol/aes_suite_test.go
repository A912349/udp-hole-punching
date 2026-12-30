package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

// TestNewAEADForSuite verifies both data-plane suites build a working AEAD with
// identical parameters (32-byte key, 12-byte nonce, 16-byte tag) so the wire
// format is byte-identical and a receiver cannot tell the suites apart from a
// frame alone -- which is exactly why the suite must be negotiated explicitly.
func TestNewAEADForSuite(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i * 7)
	}
	plaintext := []byte("mesh data plane payload that spans more than one block boundary, padded out a bit for good measure 1234567890")
	aad := []byte("peerID:nodeID")

	for _, suite := range []Suite{SuiteChaCha, SuiteAESGCM} {
		a, err := NewAEADForSuite(key, suite)
		if err != nil {
			t.Fatalf("suite %d: build: %v", suite, err)
		}
		if a.NonceSize() != 12 {
			t.Errorf("suite %d: NonceSize() = %d, want 12", suite, a.NonceSize())
		}
		if a.Overhead() != 16 {
			t.Errorf("suite %d: Overhead() = %d, want 16", suite, a.Overhead())
		}
		nonce := make([]byte, a.NonceSize())
		for i := range nonce {
			nonce[i] = byte(i)
		}
		sealed := a.Seal(nil, nonce, plaintext, aad)
		if len(sealed) != len(plaintext)+16 {
			t.Errorf("suite %d: sealed len = %d, want %d", suite, len(sealed), len(plaintext)+16)
		}
		got, err := a.Open(nil, nonce, sealed, aad)
		if err != nil {
			t.Fatalf("suite %d: open: %v", suite, err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Errorf("suite %d: round-trip mismatch", suite)
		}
	}
}

// TestNewAEADForSuiteAESGCMInterop proves SuiteAESGCM builds a real AES-GCM
// (not a fallback): output sealed here must open with a reference
// cipher.NewGCM(aes.NewCipher(key)) and vice versa.
func TestNewAEADForSuiteAESGCMInterop(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := NewAEADForSuite(key, SuiteAESGCM)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	plaintext := []byte("cross-suite interop check")
	aad := []byte("aad")

	sealedOurs := ours.Seal(nil, nonce, plaintext, aad)
	got, err := ref.Open(nil, nonce, sealedOurs, aad)
	if err != nil {
		t.Fatalf("ours not openable by reference GCM: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("reference GCM open mismatch")
	}

	sealedRef := ref.Seal(nil, nonce, plaintext, aad)
	got, err = ours.Open(nil, nonce, sealedRef, aad)
	if err != nil {
		t.Fatalf("reference GCM not openable by ours: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("ours open mismatch")
	}
}

// TestNewAEADForSuiteSuitesAreWireIncompatible documents why negotiation must
// be symmetric: the two suites are not interchangeable, so both endpoints have
// to agree on one before any DATA flows.
func TestNewAEADForSuiteSuitesAreWireIncompatible(t *testing.T) {
	key := make([]byte, 32)
	chacha, err := NewAEADForSuite(key, SuiteChaCha)
	if err != nil {
		t.Fatal(err)
	}
	aesGCM, err := NewAEADForSuite(key, SuiteAESGCM)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	sealed := chacha.Seal(nil, nonce, []byte("x"), nil)
	if _, err := aesGCM.Open(nil, nonce, sealed, nil); err == nil {
		t.Error("AES-GCM unexpectedly opened a ChaCha20-Poly1305 ciphertext")
	}
}
