//go:build !(amd64 || 386 || arm64)

package main

// hardwareAESAvailable reports false on architectures without a known
// hardware-AES path. The mesh then stays on ChaCha20-Poly1305, which is
// designed to be fast without AES-NI.
func hardwareAESAvailable() bool { return false }
