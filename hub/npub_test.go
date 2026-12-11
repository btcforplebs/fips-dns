package main

import (
	"crypto/rand"
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"
)

// formulaAddr is the mesh address written out from the formula, apart from
// meshAddrOfKey: fd followed by the first 15 bytes of sha256(key).
func formulaAddr(key [32]byte) netip.Addr {
	sum := sha256.Sum256(key[:])
	b := append([]byte{0xfd}, sum[:15]...)
	a, _ := netip.AddrFromSlice(b)
	return a
}

// A fixed vector: key = sha256("fips-dns test vector"). The npub and address
// were worked out separately (a Python BIP-173 encoder and ipaddress), so
// this also pins the encoder and the address text.
func TestFixedVector(t *testing.T) {
	key := sha256.Sum256([]byte("fips-dns test vector"))
	const wantNpub = "npub1jnhws52xrne4tyragnkgtrlksr0tews87avajryrdz4g3jt68fcs5uf992"
	const wantAddr = "fdc0:7280:f9b9:e606:e4f:2dc1:48e2:fd29"
	if got := encodeNpub(key); got != wantNpub {
		t.Fatalf("encodeNpub = %s, want %s", got, wantNpub)
	}
	npub, addr, err := meshAddr(wantNpub)
	if err != nil {
		t.Fatal(err)
	}
	if npub != wantNpub || addr.String() != wantAddr || addr != formulaAddr(key) {
		t.Fatalf("meshAddr = %s %s, want %s %s", npub, addr, wantNpub, wantAddr)
	}
}

// Random keys: encode, decode, and the address follows the formula.
func TestRandomKeys(t *testing.T) {
	for i := 0; i < 50; i++ {
		var key [32]byte
		rand.Read(key[:])
		npub := encodeNpub(key)
		got, err := decodeNpub(npub)
		if err != nil || got != key {
			t.Fatalf("round trip of %x: %x %v", key, got, err)
		}
		_, addr, err := meshAddr(strings.ToUpper(npub))
		if err != nil {
			t.Fatalf("upper-case npub refused: %v", err)
		}
		if addr != formulaAddr(key) || !strings.HasPrefix(addr.String(), "fd") {
			t.Fatalf("address %s, want %s", addr, formulaAddr(key))
		}
	}
}

func TestBadNpubs(t *testing.T) {
	key := sha256.Sum256([]byte("fips-dns test vector"))
	good := encodeNpub(key)
	flipped := []byte(good)
	if flipped[20] == 'q' {
		flipped[20] = 'p'
	} else {
		flipped[20] = 'q'
	}
	for name, in := range map[string]string{
		"empty":       "",
		"nsec":        encodeBech32("nsec", key[:]),
		"note":        encodeBech32("note", key[:]),
		"typo":        string(flipped),
		"cut short":   good[:len(good)-1],
		"mixed case":  "N" + good[1:],
		"bad char":    good[:10] + "b" + good[11:],
		"short key":   encodeBech32("npub", key[:31]),
		"long key":    encodeBech32("npub", append(key[:], 0)),
		"hex":         "94eee851461cf355907d44ec858ff680debcba07f759d90c8368aa88c97a3a71",
		"just prefix": "npub1",
	} {
		if _, err := decodeNpub(in); err == nil {
			t.Errorf("%s: %q accepted", name, in)
		}
	}
	if _, err := decodeNpub(encodeBech32("nsec", key[:])); err != errNotNpub {
		t.Errorf("nsec: got %v, want errNotNpub", err)
	}
	if _, err := decodeNpub(string(flipped)); err != errBadNpubCheck {
		t.Errorf("typo: got %v, want errBadNpubCheck", err)
	}
	if _, err := decodeNpub("  nostr:" + good + "\n"); err != nil {
		t.Errorf("nostr: prefix and spaces refused: %v", err)
	}
}
