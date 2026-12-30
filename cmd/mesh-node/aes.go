package main

// hwAES is resolved once at startup: whether this node's CPU has hardware AES
// (AES-NI on x86, ARMv8 crypto extensions on arm64). The data plane only opts
// into AES-GCM when both endpoints have it, so a node without hardware AES
// never pays for a software implementation. Tests may override this to exercise
// suite selection on any machine.
var hwAES = hardwareAESAvailable()
