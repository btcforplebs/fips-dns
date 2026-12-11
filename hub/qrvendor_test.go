package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The vendored QR generator must stay byte for byte the upstream file.
func TestQRCodeVendorUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte(qrcodeGenSource))
	if got := hex.EncodeToString(sum[:]); got != qrcodeGenSHA256 {
		t.Fatalf("qrcode.js hashes to %s, want %s", got, qrcodeGenSHA256)
	}
}
