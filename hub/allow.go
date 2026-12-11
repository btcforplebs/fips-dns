package main

// The allow list: which devices may ask this server for DNS.
//
// /cfg/allow.list is the source of truth, one device per line:
//
//	<npub> <name...>
//
// with # comments and blank lines ignored. Every change made through the hub
// (dashboard, `hub allow`, `hub setup`) rewrites it and then regenerates
// /cfg/fips/fips.d/dns-allow.nft, which the netns container reloads within a
// couple of seconds. That file lets each listed device's mesh address (one
// /128 each) reach port 53; FIPS's own default-deny drops every other DNS
// packet on the mesh. An empty list writes a file with comments only (an
// empty nft set is not valid), so nobody gets DNS.
//
// Edits keep the rest of the file as it was: comments, order and lines the
// hub can't read are left alone, so a hand-edited list survives. Lines the
// hub can't read are not allowed, and the dashboard says which ones they are.
//
// Writes are atomic (a temp file in the same folder, then rename), so the
// netns container never loads half a file.

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unicode"
)

const (
	allowListName = "allow.list"
	nftRelPath    = "fips/fips.d/dns-allow.nft"
	maxNameLen    = 64
)

// allowMu serialises edits inside this process. Another process (`hub allow`
// in a one-off container) is kept out by a lock on the folder (lockDir).
var allowMu sync.Mutex

type allowEntry struct {
	Npub string
	Name string
	Addr netip.Addr
	line int
}

type badLine struct {
	Line int
	Text string
	Why  string
}

type allowList struct {
	Entries []allowEntry
	Bad     []badLine
	lines   []string // the file as read, for edits that keep the rest
}

func allowPath(cfgDir string) string { return filepath.Join(cfgDir, allowListName) }
func nftPath(cfgDir string) string   { return filepath.Join(cfgDir, nftRelPath) }

// cleanName makes a device name one tidy line.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)
	name = strings.Join(strings.Fields(name), " ")
	if r := []rune(name); len(r) > maxNameLen {
		name = string(r[:maxNameLen])
	}
	return name
}

func parseAllowList(data []byte) allowList {
	var l allowList
	seen := map[string]bool{}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text != "" {
		l.lines = strings.Split(text, "\n")
	}
	for i, raw := range l.lines {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		npub, addr, err := meshAddr(fields[0])
		if err != nil {
			l.Bad = append(l.Bad, badLine{Line: i + 1, Text: s, Why: err.Error()})
			continue
		}
		if seen[npub] {
			l.Bad = append(l.Bad, badLine{Line: i + 1, Text: s, Why: "this device is already listed above"})
			continue
		}
		seen[npub] = true
		l.Entries = append(l.Entries, allowEntry{
			Npub: npub,
			Name: cleanName(strings.Join(fields[1:], " ")),
			Addr: addr,
			line: i,
		})
	}
	return l
}

func readAllowList(cfgDir string) (allowList, error) {
	data, err := os.ReadFile(allowPath(cfgDir))
	if errors.Is(err, os.ErrNotExist) {
		return allowList{}, nil
	}
	if err != nil {
		return allowList{}, err
	}
	return parseAllowList(data), nil
}

func (l allowList) find(npub string) (allowEntry, bool) {
	for _, e := range l.Entries {
		if e.Npub == npub {
			return e, true
		}
	}
	return allowEntry{}, false
}

func (l allowList) bytes() []byte {
	if len(l.lines) == 0 {
		return nil
	}
	return []byte(strings.Join(l.lines, "\n") + "\n")
}

var (
	errAlreadyAllowed = errors.New("that device is already allowed")
	errNotAllowed     = errors.New("that device is not on the allow list")
)

const allowListHeader = "# fips-dns allow list: devices that may use this server for DNS.\n" +
	"# One per line: <npub> <name>. Lines starting with # are ignored.\n" +
	"# Change it with the dashboard or scripts/allow.sh so the firewall follows.\n"

// addDevice puts a device on the list and rewrites the firewall file. It
// returns the entry as stored. Adding a device that is already there changes
// nothing and returns errAlreadyAllowed with the existing entry.
func addDevice(cfgDir, npub, name string) (allowEntry, error) {
	npub, addr, err := meshAddr(npub)
	if err != nil {
		return allowEntry{}, err
	}
	name = cleanName(name)
	var added allowEntry
	err = editAllowList(cfgDir, func(l *allowList) error {
		if e, ok := l.find(npub); ok {
			added = e
			return errAlreadyAllowed
		}
		if len(l.lines) == 0 {
			l.lines = strings.Split(strings.TrimSuffix(allowListHeader, "\n"), "\n")
		}
		line := npub
		if name != "" {
			line += " " + name
		}
		l.lines = append(l.lines, line)
		added = allowEntry{Npub: npub, Name: name, Addr: addr}
		return nil
	})
	return added, err
}

// removeDevice takes a device off the list and rewrites the firewall file.
func removeDevice(cfgDir, npub string) (allowEntry, error) {
	npub, _, err := meshAddr(npub)
	if err != nil {
		return allowEntry{}, err
	}
	var removed allowEntry
	err = editAllowList(cfgDir, func(l *allowList) error {
		e, ok := l.find(npub)
		if !ok {
			return errNotAllowed
		}
		removed = e
		l.lines = append(l.lines[:e.line:e.line], l.lines[e.line+1:]...)
		return nil
	})
	return removed, err
}

// editAllowList reads the list, applies change, and writes the list and the
// firewall file, all under the locks. When change returns an error nothing
// is written.
func editAllowList(cfgDir string, change func(*allowList) error) error {
	allowMu.Lock()
	defer allowMu.Unlock()
	unlock := lockDir(cfgDir)
	defer unlock()

	l, err := readAllowList(cfgDir)
	if err != nil {
		return err
	}
	if err := change(&l); err != nil {
		return err
	}
	data := l.bytes()
	if err := writeAtomic(allowPath(cfgDir), data); err != nil {
		return err
	}
	return writeNFT(cfgDir, parseAllowList(data))
}

// syncNFT rewrites the firewall file from the list as it is now, so a list
// edited by hand takes effect when the hub starts. It reports whether the
// file changed.
func syncNFT(cfgDir string) (bool, error) {
	allowMu.Lock()
	defer allowMu.Unlock()
	unlock := lockDir(cfgDir)
	defer unlock()
	l, err := readAllowList(cfgDir)
	if err != nil {
		return false, err
	}
	want := renderNFT(l)
	if have, err := os.ReadFile(nftPath(cfgDir)); err == nil && bytes.Equal(have, want) {
		return false, nil
	}
	return true, writeNFT(cfgDir, l)
}

// nftInSync reports whether the firewall file matches the list.
func nftInSync(cfgDir string, l allowList) bool {
	have, err := os.ReadFile(nftPath(cfgDir))
	return err == nil && bytes.Equal(have, renderNFT(l))
}

func writeNFT(cfgDir string, l allowList) error {
	p := nftPath(cfgDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return writeAtomic(p, renderNFT(l))
}

// nftComment keeps a device name safe inside an nft comment: printable ASCII
// only, on one line.
func nftComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// renderNFT is the dns-allow.nft that fips.nft includes.
func renderNFT(l allowList) []byte {
	var b bytes.Buffer
	b.WriteString("# GENERATED by the fips-dns hub from cfg/allow.list. Do not edit: change\n")
	b.WriteString("# the allow list (dashboard or scripts/allow.sh) and this file follows.\n")
	b.WriteString("# Mesh nodes listed here may ask Pi-hole for DNS (port 53 only). One /128\n")
	b.WriteString("# per device; address = fd + first 15 bytes of sha256(x-only pubkey).\n")
	if len(l.Entries) == 0 {
		b.WriteString("# No devices are allowed yet, so fips.nft's default-deny drops all DNS\n")
		b.WriteString("# from the mesh.\n")
		return b.Bytes()
	}
	addrs := make([]string, 0, len(l.Entries))
	for _, e := range l.Entries {
		name := e.Name
		if name == "" {
			name = "(no name)"
		}
		fmt.Fprintf(&b, "#   %s  %s (%s)\n", e.Addr, nftComment(name), shortNpubASCII(e.Npub))
		addrs = append(addrs, e.Addr.String())
	}
	b.WriteString("# Everything else on fips0 is dropped by fips.nft's default-deny.\n")
	fmt.Fprintf(&b, "define fips_dns_clients = { %s }\n", strings.Join(addrs, ", "))
	b.WriteString("ip6 saddr $fips_dns_clients udp dport 53 accept\n")
	b.WriteString("ip6 saddr $fips_dns_clients tcp dport 53 accept\n")
	return b.Bytes()
}

func shortNpubASCII(npub string) string {
	if len(npub) <= 20 {
		return npub
	}
	return npub[:10] + "..." + npub[len(npub)-5:]
}

// writeAtomic replaces path with data: a temp file in the same folder,
// flushed, mode 0644, then renamed over the old one.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op once renamed
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// lockDir holds an exclusive lock on the config folder until the returned
// function is called, so two processes never edit the list at once. Where
// the folder can't be locked (some shared mounts), it carries on without.
func lockDir(dir string) func() {
	f, err := os.Open(dir)
	if err != nil {
		return func() {}
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return func() {}
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}

// runAllow is `hub allow add|remove|list`.
func runAllow(args []string, cfgDir string, out, errOut io.Writer) int {
	usage := func() int {
		fmt.Fprintln(errOut, "usage: hub allow add <npub> [name]  |  hub allow remove <npub>  |  hub allow list  |  hub allow example-npub")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "add":
		if len(args) < 2 {
			return usage()
		}
		e, err := addDevice(cfgDir, args[1], strings.Join(args[2:], " "))
		switch {
		case errors.Is(err, errAlreadyAllowed):
			fmt.Fprintf(out, "Already allowed: %s  %s  %s\n", e.Npub, e.Addr, e.Name)
			return 0
		case err != nil:
			fmt.Fprintf(errOut, "Not added: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Allowed: %s  %s  %s\n", e.Npub, e.Addr, e.Name)
		fmt.Fprintln(out, "It can use this server for DNS within a few seconds.")
		return 0
	case "remove":
		if len(args) != 2 {
			return usage()
		}
		e, err := removeDevice(cfgDir, args[1])
		if err != nil {
			fmt.Fprintf(errOut, "Not removed: %v\n", err)
			return 1
		}
		fmt.Fprintf(out, "Removed: %s  %s  %s\n", e.Npub, e.Addr, e.Name)
		return 0
	case "example-npub":
		// A throwaway, valid device ID (fresh random key), for tests.
		if len(args) != 1 {
			return usage()
		}
		var k [32]byte
		if _, err := rand.Read(k[:]); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		fmt.Fprintln(out, encodeNpub(k))
		return 0
	case "list":
		if len(args) != 1 {
			return usage()
		}
		l, err := readAllowList(cfgDir)
		if err != nil {
			fmt.Fprintf(errOut, "Can't read the allow list: %v\n", err)
			return 1
		}
		printAllowList(out, l)
		if len(l.Entries) == 0 {
			fmt.Fprintln(errOut, "No devices are allowed yet.")
		}
		for _, b := range l.Bad {
			fmt.Fprintf(errOut, "allow.list line %d ignored: %s\n", b.Line, b.Why)
		}
		return 0
	}
	return usage()
}

// printAllowList writes one device per line, npub<TAB>mesh address<TAB>name,
// and nothing else: scripts read it.
func printAllowList(out io.Writer, l allowList) {
	for _, e := range l.Entries {
		fmt.Fprintf(out, "%s\t%s\t%s\n", e.Npub, e.Addr, e.Name)
	}
}
