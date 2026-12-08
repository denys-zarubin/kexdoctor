package tlsrules

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// TestRealProbe runs the rules over assets the tls scanner produced on
// 2026-12-08 for github.com, cloudflare.com and letsencrypt.org
// (kexdoctor tls ... --format json, assets only). It guards the contract with
// the scanner: attribute names, chain positions and the appended trust anchor.
func TestRealProbe(t *testing.T) {
	raw, err := os.ReadFile("testdata/probe-2026-12-08.json")
	if err != nil {
		t.Fatal(err)
	}
	var assets []model.Asset
	if err := json.Unmarshal(raw, &assets); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	got := map[string]model.Finding{}
	for _, f := range evaluate(t, "baseline", now, assets) {
		key := f.RuleID + " " + f.Location.Host
		if _, dup := got[key]; dup {
			t.Errorf("two findings for %s", key)
		}
		got[key] = f
	}
	want := map[string]struct {
		sev  model.Severity
		wave model.Wave
		has  string
	}{
		// github.com offers no post-quantum group and is not the user's server.
		"TLS-KEX-001 github.com:443":    {model.SeverityMedium, model.WavePlan, "Wait for github.com to enable X25519MLKEM768"},
		"CERT-CHAIN-001 github.com:443": {model.SeverityLow, model.WaveWatch, "Sectigo Public Server Authentication CA DV E36"},
		"CERT-KEY-001 github.com:443":   {model.SeverityInfo, model.WaveWatch, "ECDSA P-256"},
		// cloudflare.com: hybrid negotiated, P-256 intermediate WE1.
		"CERT-CHAIN-001 cloudflare.com:443": {model.SeverityHigh, model.WaveNext, "(WE1)"},
		"CERT-KEY-001 cloudflare.com:443":   {model.SeverityLow, model.WaveNext, "ECDSA P-256"},
		"TLS-VER-001 cloudflare.com:443":    {model.SeverityHigh, model.WaveNow, "accepts TLS 1.1 and TLS 1.0"},
		// letsencrypt.org: P-384 CA keys all the way, P-256 leaf.
		"CERT-KEY-001 letsencrypt.org:443": {model.SeverityLow, model.WaveNext, "ECDSA P-256"},
	}
	for key, w := range want {
		f, ok := got[key]
		if !ok {
			t.Errorf("missing %s", key)
			continue
		}
		if f.Severity != w.sev || f.Wave != w.wave {
			t.Errorf("%s: %s/%s, want %s/%s", key, f.Severity, f.Wave, w.sev, w.wave)
		}
		if !strings.Contains(text(f), w.has) {
			t.Errorf("%s: text lacks %q:\n%s", key, w.has, text(f))
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			t.Errorf("unexpected finding %s: %s", key, got[key].Title)
		}
	}
	// The root is part of each chain (appended trust anchor), so no finding
	// says that the root is unknown, and the cross-signed root certificate
	// the server sends is not taken for the root.
	if f := got["CERT-CHAIN-001 cloudflare.com:443"]; strings.Contains(text(f), "does not include its root") || !strings.Contains(text(f), "root: subject") {
		t.Errorf("root handling:\n%s", text(f))
	}
	// Under nsa-2026-12 the 256-bit hybrid is below the target and the
	// target was refused.
	n := 0
	for _, f := range evaluate(t, "nsa-2026-12", now, assets) {
		if f.RuleID == "TLS-KEX-004" {
			n++
			if !strings.Contains(f.Title, "refuses SecP384r1MLKEM1024") {
				t.Errorf("TLS-KEX-004 title: %s", f.Title)
			}
		}
	}
	if n != 2 {
		t.Errorf("TLS-KEX-004 under nsa-2026-12: %d findings, want 2 (cloudflare.com, letsencrypt.org)", n)
	}
}
