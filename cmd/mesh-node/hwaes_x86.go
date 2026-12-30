//go:build amd64 || 386

package main

import "golang.org/x/sys/cpu"

// hardwareAESAvailable reports whether the CPU exposes hardware AES (AES-NI on
// x86/386). Go's crypto/cipher binds AES-GCM to those instructions
// automatically, so selecting SuiteAESGCM on such a CPU is strictly faster than
// ChaCha20-Poly1305.
func hardwareAESAvailable() bool { return cpu.X86.HasAES }
