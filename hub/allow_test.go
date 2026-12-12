package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// testNpub is a made-up device ID, the same for the same seed.
func testNpub(t *testing.T, seed int) string {
	t.Helper()
	return encodeNpub(sha256.Sum256([]byte(fmt.Sprintf("fips-dns test device %d", seed))))
}

func testAddr(t *testing.T, seed int) string {
	t.Helper()
	_, a, err := meshAddr(testNpub(t, seed))
	if err != nil {
		t.Fatal(err)
	}
	return a.String()
}

func TestParseKeepsCommentsAndSkipsBadLines(t *testing.T) {
	in := "# my devices\n\n" + testNpub(t, 1) + "   Phone  one \n" +
		"npub1nope Broken\n" + testNpub(t, 2) + "\n" + testNpub(t, 1) + " again\n"
	l := parseAllowList([]byte(in))
	if len(l.Entries) != 2 || l.Entries[0].Name != "Phone one" || l.Entries[1].Name != "" {
		t.Fatalf("entries: %+v", l.Entries)
	}
	if len(l.Bad) != 2 || l.Bad[0].Line != 4 || l.Bad[1].Line != 6 {
		t.Fatalf("bad lines: %+v", l.Bad)
	}
	if string(l.bytes()) != in {
		t.Fatalf("bytes() changed the file:\n%q", l.bytes())
	}
}

func TestOnCurve(t *testing.T) {
	// The droplet node's key (a real one) is a point; x = 5 is not
	// (5^3 + 7 = 132 is not a square mod p); x = p is out of range.
	real, err := decodeNpub("npub1emh5ltshpq4fc304pm8gl7pxtfmpqqgz2xcm8kqm4mxwlde7zupqgrma73")
	if err != nil || !onCurve(real) {
		t.Fatalf("a real key is not on the curve: %v", err)
	}
	var five, p [32]byte
	five[31] = 5
	curveP.FillBytes(p[:])
	if onCurve(five) || onCurve(p) {
		t.Fatal("off-curve x accepted")
	}
}

func TestNFTInSync(t *testing.T) {
	dir := t.TempDir()
	l := parseAllowList([]byte(testNpub(t, 1) + " Phone\nFD99::1 by address\n"))
	if len(l.Entries) != 1 || len(l.AddrOnly) != 1 || len(l.Bad) != 0 {
		t.Fatalf("parsed %+v", l)
	}
	if !nftInSync(dir, allowList{}) {
		t.Fatal("no file and an empty list should agree")
	}
	if nftInSync(dir, l) {
		t.Fatal("no file yet, but the list has devices")
	}
	os.MkdirAll(filepath.Dir(nftPath(dir)), 0o755)
	// What fips/allow-apply.sh writes.
	file := "# GENERATED\n#   x  Phone\ndefine fips_dns_clients = { " + testAddr(t, 1) + ", fd99::1 }\n" +
		"ip6 saddr $fips_dns_clients udp dport 53 accept\n"
	os.WriteFile(nftPath(dir), []byte(file), 0o644)
	if !nftInSync(dir, l) {
		t.Fatal("file matches the list")
	}
	os.WriteFile(nftPath(dir), []byte("define fips_dns_clients = { "+testAddr(t, 1)+" }\n"), 0o644)
	if nftInSync(dir, l) {
		t.Fatal("file lacks the address line")
	}
	os.WriteFile(nftPath(dir), []byte("# nobody\n"), 0o644)
	if !nftInSync(dir, allowList{}) || nftInSync(dir, l) {
		t.Fatal("comments-only file = nobody")
	}
}

func TestAddRemoveEditsTheList(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(allowPath(dir), []byte("# kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := addDevice(dir, testNpub(t, 1), "Phone\nline two"); err != nil {
		t.Fatal(err)
	}
	if _, err := addDevice(dir, strings.ToUpper(testNpub(t, 1)), "x"); err != errAlreadyAllowed {
		t.Fatalf("second add: %v, want errAlreadyAllowed", err)
	}
	if _, err := addDevice(dir, testNpub(t, 2), ""); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(allowPath(dir))
	want := "# kept\n" + testNpub(t, 1) + " Phone line two\n" + testNpub(t, 2) + "\n"
	if string(data) != want {
		t.Fatalf("allow.list:\n%s\nwant:\n%s", data, want)
	}
	if fi, err := os.Stat(allowPath(dir)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("allow.list: %v %v, want mode 0644", fi.Mode(), err)
	}
	if _, err := os.Stat(nftPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("the hub must not write the firewall file (netns does): %v", err)
	}
	if _, err := removeDevice(dir, testNpub(t, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := removeDevice(dir, testNpub(t, 1)); err != errNotAllowed {
		t.Fatalf("second remove: %v", err)
	}
	if _, err := removeDevice(dir, testNpub(t, 2)); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(allowPath(dir))
	if string(data) != "# kept\n" {
		t.Fatalf("after removing all: %q", data)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".*tmp*"))
	left2, _ := filepath.Glob(filepath.Join(dir, "fips", "fips.d", ".*tmp*"))
	if len(left)+len(left2) > 0 {
		t.Fatalf("temp files left behind: %v %v", left, left2)
	}
}

func TestConcurrentAddsAllLand(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := addDevice(dir, testNpub(t, i), fmt.Sprintf("d%d", i)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	l, _ := readAllowList(dir)
	if len(l.Entries) != 20 {
		t.Fatalf("%d entries", len(l.Entries))
	}
}

func TestAllowCLI(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runAllow(args, dir, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	if code, out, _ := run("list"); code != 0 || out != "" {
		t.Fatalf("empty list: %d %q", code, out)
	}
	if code, _, e := run("add", "npub1nope", "x"); code != 1 || !strings.Contains(e, "device ID") {
		t.Fatalf("bad npub: %d %q", code, e)
	}
	if code, _, e := run("add", encodeBech32("nsec", make([]byte, 32))); code != 1 || !strings.Contains(e, "npub1") {
		t.Fatalf("nsec: %d %q", code, e)
	}
	if code, _, _ := run("add", testNpub(t, 1), "My", "Phone"); code != 0 {
		t.Fatal("add failed")
	}
	if code, _, _ := run("add", testNpub(t, 1)); code != 0 {
		t.Fatal("re-add should succeed quietly")
	}
	code, out, _ := run("list")
	if want := testNpub(t, 1) + "\t" + testAddr(t, 1) + "\tMy Phone\n"; code != 0 || out != want {
		t.Fatalf("list: %q, want %q", out, want)
	}
	if code, _, _ := run("remove", testNpub(t, 1)); code != 0 {
		t.Fatal("remove failed")
	}
	if code, _, _ := run("remove", testNpub(t, 1)); code != 1 {
		t.Fatal("removing a device not listed should fail")
	}
	code, out, _ = run("example-npub")
	if _, _, err := meshAddr(strings.TrimSpace(out)); code != 0 || err != nil || strings.Count(out, "\n") != 1 {
		t.Fatalf("example-npub: %d %q %v", code, out, err)
	}
	for i := 0; i < 20; i++ {
		_, o, _ := run("example-npub")
		k, err := decodeNpub(strings.TrimSpace(o))
		if err != nil || !onCurve(k) {
			t.Fatalf("example-npub made %q, which FIPS would refuse (not a curve point)", o)
		}
	}
	if code, _, _ := run("frob"); code != 2 {
		t.Fatal("unknown verb should be a usage error")
	}
}
