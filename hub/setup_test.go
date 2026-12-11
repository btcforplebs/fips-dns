package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func runSetupWith(t *testing.T, cfg config, input string, args ...string) (int, string) {
	t.Helper()
	old := setupNodeWait
	setupNodeWait = 0
	defer func() { setupNodeWait = old }()
	var out bytes.Buffer
	code := runSetup(args, cfg, strings.NewReader(input), &out)
	return code, out.String()
}

func TestSetupAddsConfirmedDevices(t *testing.T) {
	cfg := deadConfig(t)
	writeNode(t, cfg, testNpub(t, 9))
	input := "npub1typo\n" + testNpub(t, 1) + "\nPhone\ny\n" + testNpub(t, 2) + "\nLaptop\nn\n" + testNpub(t, 1) + "\n\n"
	code, out := runSetupWith(t, cfg, input)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{testNpub(t, 9), testAddr(t, 9), "this computer's address on your network port 21210 (UDP)",
		"is not valid", "Allowed. Phone", "Not added.", "Already allowed, as Phone", "1 device added."} {
		if !strings.Contains(out, want) {
			t.Errorf("setup output lacks %q:\n%s", want, out)
		}
	}
	l, _ := readAllowList(cfg.cfgDir)
	if len(l.Entries) != 1 || l.Entries[0].Name != "Phone" {
		t.Fatalf("entries: %+v", l.Entries)
	}
}

func TestSetupNoTerminalAndSkip(t *testing.T) {
	cfg := deadConfig(t)
	start := time.Now()
	if code, out := runSetupWith(t, cfg, ""); code != 0 || !strings.Contains(out, "FIPS key isn") {
		t.Fatalf("no input: %d\n%s", code, out)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("setup hung with no input")
	}
	t.Setenv("FIPS_DNS_SKIP_SETUP", "1")
	if code, out := runSetupWith(t, cfg, testNpub(t, 1)+"\nx\ny\n"); code != 0 || out != "" {
		t.Fatalf("skip: %d %q", code, out)
	}
}

func TestSetupIfNew(t *testing.T) {
	cfg := deadConfig(t)
	addDevice(cfg.cfgDir, testNpub(t, 1), "Phone")
	addDevice(cfg.cfgDir, testNpub(t, 2), "Laptop")
	code, out := runSetupWith(t, cfg, testNpub(t, 3)+"\nX\ny\n", "--if-new")
	if code != 0 || out != "2 devices already allowed; add more on the dashboard or with scripts/allow.sh.\n" {
		t.Fatalf("--if-new: %d %q", code, out)
	}
	if code, _ := runSetupWith(t, cfg, "", "--bogus"); code != 2 {
		t.Fatal("unknown flag should be a usage error")
	}
}
