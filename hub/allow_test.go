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

func TestRenderNFT(t *testing.T) {
	empty := string(renderNFT(allowList{}))
	if strings.Contains(empty, "define") || strings.Contains(empty, "accept") {
		t.Fatalf("empty list must have comments only:\n%s", empty)
	}
	for _, line := range strings.Split(strings.TrimSpace(empty), "\n") {
		if !strings.HasPrefix(line, "#") {
			t.Fatalf("non-comment line in the empty file: %q", line)
		}
	}
	l := parseAllowList([]byte(testNpub(t, 1) + " Phone\n" + testNpub(t, 2) + " Bad\nname\x7fé\n"))
	got := string(renderNFT(l))
	want := fmt.Sprintf("define fips_dns_clients = { %s, %s }\n"+
		"ip6 saddr $fips_dns_clients udp dport 53 accept\n"+
		"ip6 saddr $fips_dns_clients tcp dport 53 accept\n", testAddr(t, 1), testAddr(t, 2))
	if !strings.HasSuffix(got, want) || !strings.HasPrefix(got, "# GENERATED") {
		t.Fatalf("got:\n%s\nwant suffix:\n%s", got, want)
	}
	for _, c := range got {
		if c > 0x7e {
			t.Fatalf("non-ASCII in the nft file:\n%s", got)
		}
	}
}

func TestAddRemoveWritesBothFiles(t *testing.T) {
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
	for _, p := range []string{allowPath(dir), nftPath(dir)} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v, want mode 0644", p, fi.Mode(), err)
		}
	}
	nft, _ := os.ReadFile(nftPath(dir))
	if !strings.Contains(string(nft), testAddr(t, 1)+", "+testAddr(t, 2)) {
		t.Fatalf("nft:\n%s", nft)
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
	nft, _ = os.ReadFile(nftPath(dir))
	if strings.Contains(string(nft), "define") {
		t.Fatalf("empty list still defines a set:\n%s", nft)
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
	if len(l.Entries) != 20 || !nftInSync(dir, l) {
		t.Fatalf("%d entries, nft in sync %v", len(l.Entries), nftInSync(dir, l))
	}
}

func TestSyncNFTFollowsHandEdits(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(allowPath(dir), []byte(testNpub(t, 3)+" Laptop\n"), 0o644)
	if changed, err := syncNFT(dir); err != nil || !changed {
		t.Fatalf("first sync: %v %v", changed, err)
	}
	if changed, err := syncNFT(dir); err != nil || changed {
		t.Fatalf("second sync: %v %v", changed, err)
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
	if code, _, _ := run("frob"); code != 2 {
		t.Fatal("unknown verb should be a usage error")
	}
}
