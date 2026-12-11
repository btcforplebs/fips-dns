package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deadConfig is a hub whose probes reach nothing, with its own config folder.
func deadConfig(t *testing.T) config {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cfg := loadConfig()
	cfg.cfgDir = t.TempDir()
	cfg.piholeDNS = addr
	cfg.docsAddr = addr
	return cfg
}

func writeNode(t *testing.T, cfg config, content string) {
	t.Helper()
	os.MkdirAll(filepath.Join(cfg.cfgDir, "fips"), 0o755)
	if err := os.WriteFile(filepath.Join(cfg.cfgDir, "fips", "fips.pub"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = "localhost:8080"
	h.ServeHTTP(rec, r)
	return rec
}

func post(t *testing.T, h http.Handler, path string, v url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = "localhost:8080"
	r.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestDashboardShowsNodeAndLink(t *testing.T) {
	cfg := deadConfig(t)
	cfg.hostAddr = "192.168.1.20"
	npub := testNpub(t, 9)
	writeNode(t, cfg, npub+"\n")
	rec := get(t, newMux(cfg), "/")
	body := rec.Body.String()
	for _, want := range []string{npub, testAddr(t, 9), "192.168.1.20:21210", `data-npub="` + npub + `"`,
		"Pi-hole isn&#39;t answering", `href="http://localhost:8053/admin"`, `href="` + onlineGuideURL + `"`, "none yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	if rec.Code != http.StatusOK || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("status %d, framing %q", rec.Code, rec.Header().Get("X-Frame-Options"))
	}
}

func TestNodeKeyMissingAndHex(t *testing.T) {
	cfg := deadConfig(t)
	body := get(t, newMux(cfg), "/").Body.String()
	if !strings.Contains(body, "FIPS key isn") || !strings.Contains(body, "this computer&#39;s address:21210") {
		t.Fatalf("missing key / unknown address not explained:\n%s", body)
	}
	key := sha256.Sum256([]byte("fips-dns test vector"))
	writeNode(t, cfg, hex.EncodeToString(key[:]))
	n, err := readNode(cfg.cfgDir)
	if err != nil || n.Npub != encodeNpub(key) {
		t.Fatalf("hex fips.pub: %+v %v", n, err)
	}
	var out, errOut bytes.Buffer
	if runNode(cfg.cfgDir, &out, &errOut) != 0 || out.String() != n.Npub+"\t"+n.Addr.String()+"\n" {
		t.Fatalf("hub node: %q", out.String())
	}
	if runNode(t.TempDir(), &out, &errOut) != 1 || errOut.Len() == 0 {
		t.Fatal("hub node without a key should fail with a message")
	}
}

func TestAddAndRemoveRoundTrip(t *testing.T) {
	cfg := deadConfig(t)
	h := newMux(cfg)
	npub := testNpub(t, 4)

	// First post: a confirmation, nothing written.
	rec := post(t, h, "/devices/add", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}, "name": {"Tablet"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Allow Tablet?") {
		t.Fatalf("add without confirm: %d\n%s", rec.Code, rec.Body.String())
	}
	if l, _ := readAllowList(cfg.cfgDir); len(l.Entries) != 0 {
		t.Fatal("added before confirming")
	}
	rec = post(t, h, "/devices/add", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}, "name": {"Tablet"}, "confirm": {"yes"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed add: %d %s", rec.Code, rec.Body.String())
	}
	body := get(t, h, "/?done=added").Body.String()
	if !strings.Contains(body, "Device allowed") || !strings.Contains(body, testAddr(t, 4)) || !strings.Contains(body, "Tablet") {
		t.Fatalf("dashboard after add:\n%s", body)
	}
	rec = post(t, h, "/devices/add", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}, "confirm": {"yes"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second add: %d", rec.Code)
	}

	rec = post(t, h, "/devices/remove", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Remove Tablet?") {
		t.Fatalf("remove without confirm: %d", rec.Code)
	}
	rec = post(t, h, "/devices/remove", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}, "confirm": {"yes"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed remove: %d", rec.Code)
	}
	if l, _ := readAllowList(cfg.cfgDir); len(l.Entries) != 0 {
		t.Fatal("still listed after remove")
	}
}

func TestFormsRefuseBadInput(t *testing.T) {
	cfg := deadConfig(t)
	h := newMux(cfg)
	npub := testNpub(t, 5)
	if rec := post(t, h, "/devices/add", url.Values{"csrf": {"wrong"}, "npub": {npub}, "confirm": {"yes"}}); rec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF: %d", rec.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/devices/add", strings.NewReader(url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}, "confirm": {"yes"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://evil.example")
	r.Host = "localhost:8080"
	if rec := serve(h, r); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d", rec.Code)
	}
	rec := post(t, h, "/devices/add", url.Values{"csrf": {cfg.csrfToken}, "npub": {"npub1typo"}, "name": {"X"}, "confirm": {"yes"}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `value="npub1typo"`) {
		t.Errorf("bad npub: %d (form should keep what was typed)", rec.Code)
	}
	if rec := post(t, h, "/devices/remove", url.Values{"csrf": {cfg.csrfToken}, "npub": {npub}}); rec.Code != http.StatusNotFound {
		t.Errorf("remove unlisted: %d", rec.Code)
	}
	if rec := get(t, h, "/devices/add"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /devices/add: %d", rec.Code)
	}
	if l, _ := readAllowList(cfg.cfgDir); len(l.Entries) != 0 {
		t.Fatal("a refused form wrote the list")
	}
}

func TestHealthzAndQRAsset(t *testing.T) {
	cfg := lanConfig(t)
	h := newMux(cfg)
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	r.RemoteAddr = "127.0.0.1:4000"
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Fatalf("healthz behind a login: %d", rec.Code)
	}
	srv := httptest.NewServer(newMux(deadConfig(t)))
	defer srv.Close()
	if runHealth(strings.TrimPrefix(srv.URL, "http://")) != 0 {
		t.Fatal("hub health against a running hub failed")
	}
	if runHealth("127.0.0.1:1") == 0 {
		t.Fatal("hub health against nothing passed")
	}
	if body := get(t, newMux(deadConfig(t)), "/assets/qrcode.js").Body.String(); body != qrcodeGenSource {
		t.Fatal("qrcode.js not served verbatim")
	}
}

func TestStatusAPI(t *testing.T) {
	cfg := deadConfig(t)
	addDevice(cfg.cfgDir, testNpub(t, 6), "Phone")
	body := get(t, newMux(cfg), "/api/status").Body.String()
	if !strings.Contains(body, testAddr(t, 6)) || strings.Contains(body, cfg.csrfToken) {
		t.Fatalf("status API: %s", body)
	}
}
