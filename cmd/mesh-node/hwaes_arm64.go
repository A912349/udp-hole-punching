//go:build arm64

package main

import "golang.org/x/sys/cpu"

// hardwareAESAvailable reports whether the CPU exposes the ARMv8 crypto
// extensions (hardware AES). Modern phones and ARM servers commonly have them;
// Go's crypto/cipher uses them for AES-GCM when present.
func hardwareAESAvailable() bool { return cpu.ARM64.HasAES }
