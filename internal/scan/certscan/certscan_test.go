package certscan

import (
	"context"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/x509util"
	"github.com/denys-zarubin/kexdoctor/internal/x509util/certtest"
)

var factory = sync.OnceValue(certtest.NewFactory)

// pki is a P-384 root, a P-256 intermediate and an Ed25519 leaf.
type pki struct {
	root, inter, leaf certtest.Pair
}

func newPKI(t testing.TB) pki {
	t.Helper()
	f := factory()
	root := f.SelfSigned(t, certtest.P384, "Test Root", certtest.CA())
	inter := f.Issue(t, root, certtest.P256, "Test Intermediate", certtest.CA())
	leaf := f.Issue(t, inter, certtest.Ed25519, "www.example.test")
	return pki{root, inter, leaf}
}

// fakeKey is a private key block whose body is not base64. If anything
// tried to decode it the test would not notice by itself, but x509util's own
// tests do; here it stands for "a key is in this file".
func fakeKey(label string) []byte {
	return []byte("-----BEGIN " + label + "-----\n!!!! not a key, never decoded !!!!\n-----END " + label + "-----\n")
}

// write creates a file and its parent directories.
func write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// tempDir is t.TempDir with links resolved, so that the paths the scanner
// reports can be compared with the ones the test built (on macOS the
// temporary directory is reached through a link).
func tempDir(t testing.TB) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

type logger struct {
	mu    sync.Mutex
	lines []string
}

func (l *logger) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func newEnv(opts scan.Options) (*scan.Env, *logger) {
	log := &logger{}
	return &scan.Env{
		Exec: &scan.FakeRunner{},
		Opts: opts,
		Now:  certtest.Epoch(),
		Logf: log.logf,
	}, log
}

func run(t testing.TB, env *scan.Env) scan.Result {
	t.Helper()
	res, err := (&Scanner{}).Scan(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// byLocation indexes assets by "path" or "path (detail)".
func byLocation(t testing.TB, assets []model.Asset) map[string]model.Asset {
	t.Helper()
	out := map[string]model.Asset{}
	for _, a := range assets {
		key := a.Location.String()
		if _, dup := out[key]; dup {
			t.Errorf("two assets at %s", key)
		}
		out[key] = a
	}
	return out
}

func locations(assets []model.Asset) []string {
	var out []string
	for _, a := range assets {
		out = append(out, a.Location.String())
	}
	return out
}

func wantAttrs(t testing.TB, a model.Asset, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if got := a.Attr(k); got != v {
			t.Errorf("%s: attr %s = %q, want %q", a.Location.String(), k, got, v)
		}
	}
}

func keyRaw(a model.Asset) string {
	if k := a.Algos(model.SchemeX509Key, model.RoleKey); len(k) == 1 {
		return k[0].Raw
	}
	return ""
}

func TestRegistered(t *testing.T) {
	s, ok := scan.Get("certs")
	if !ok {
		t.Fatal("scanner certs is not registered")
	}
	if s.Name() != Name || s.Description() == "" {
		t.Errorf("name %q, description %q", s.Name(), s.Description())
	}
}

func TestSkipped(t *testing.T) {
	env, _ := newEnv(scan.Options{})
	if res := run(t, env); res.Skipped == "" || len(res.Assets) != 0 || res.Network {
		t.Errorf("no paths, no system: %+v", res)
	}
	// System locations enabled, none of them present under Root.
	env, _ = newEnv(scan.Options{System: true})
	env.Root = tempDir(t)
	if res := run(t, env); res.Skipped == "" || res.Partial != "" {
		t.Errorf("empty system: %+v", res)
	}
}

func TestBundle(t *testing.T) {
	p := newPKI(t)
	dir := tempDir(t)
	chain := filepath.Join(dir, "fullchain.pem")
	write(t, chain, certtest.PEM(p.leaf.Cert, p.inter.Cert, p.root.Cert))
	single := filepath.Join(dir, "leaf.crt")
	write(t, single, certtest.PEM(p.leaf.Cert))

	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	if res.Skipped != "" || res.Partial != "" || res.Network {
		t.Errorf("skipped=%q partial=%q network=%v", res.Skipped, res.Partial, res.Network)
	}
	if len(res.Assets) != 4 {
		t.Fatalf("got %d assets at %v, want 4", len(res.Assets), locations(res.Assets))
	}
	got := byLocation(t, res.Assets)

	rootFP := x509util.Fingerprint(p.root.Cert.Raw)
	interFP := x509util.Fingerprint(p.inter.Cert.Raw)
	tests := []struct {
		loc, name, key string
		usage          model.Usage
		attrs          map[string]string
	}{
		{chain + " (certificate 1 of 3)", "www.example.test", "Ed25519", model.UsageAuthentication, map[string]string{
			AttrBundleIndex: "1", AttrBundleSize: "3", AttrFile: chain, AttrFormat: "pem", AttrOrigin: "path", AttrKeyInFile: "",
			x509util.AttrSigBy: "ECDSA-P256", x509util.AttrSigBySHA256: interFP, x509util.AttrDaysLeft: "60",
			x509util.AttrIsCA: "false", x509util.AttrSHA256: x509util.Fingerprint(p.leaf.Cert.Raw),
		}},
		{chain + " (certificate 2 of 3)", "Test Intermediate", "ECDSA-P256", model.UsageSigning, map[string]string{
			AttrBundleIndex: "2", x509util.AttrSigBy: "ECDSA-P384", x509util.AttrSigBySHA256: rootFP, x509util.AttrIsCA: "true",
		}},
		{chain + " (certificate 3 of 3)", "Test Root", "ECDSA-P384", model.UsageSigning, map[string]string{
			AttrBundleIndex: "3", x509util.AttrSigBy: "ECDSA-P384", x509util.AttrSelfSigned: "true",
		}},
		// Alone in its file: the issuer is not at hand, so no sig_by.
		{single, "www.example.test", "Ed25519", model.UsageAuthentication, map[string]string{
			AttrBundleIndex: "1", AttrBundleSize: "1", AttrFile: single, x509util.AttrSigBy: "", x509util.AttrSigKeyBits: "256",
		}},
	}
	ids := map[string]bool{}
	for _, tc := range tests {
		a, ok := got[tc.loc]
		if !ok {
			t.Errorf("no asset at %s; have %v", tc.loc, locations(res.Assets))
			continue
		}
		if a.Kind != model.KindCertificate || a.Scanner != "certs" || a.Name != tc.name || a.Usage != tc.usage {
			t.Errorf("%s: kind/scanner/name/usage = %s/%s/%q/%s", tc.loc, a.Kind, a.Scanner, a.Name, a.Usage)
		}
		if a.Location.Line != 0 || a.Location.Host != "" {
			t.Errorf("%s: location %+v", tc.loc, a.Location)
		}
		if got := keyRaw(a); got != tc.key {
			t.Errorf("%s: key = %q, want %q", tc.loc, got, tc.key)
		}
		if len(a.Algorithms) != 2 {
			t.Errorf("%s: %d algorithms", tc.loc, len(a.Algorithms))
		}
		wantAttrs(t, a, tc.attrs)
		if ids[a.ID] || !strings.HasPrefix(a.ID, "certificate:") {
			t.Errorf("%s: ID %q repeated or malformed", tc.loc, a.ID)
		}
		ids[a.ID] = true
	}

	// IDs are stable from run to run.
	again := run(t, env)
	for i := range res.Assets {
		if again.Assets[i].ID != res.Assets[i].ID {
			t.Errorf("asset %d: ID changed between runs", i)
		}
	}
}

func TestCandidates(t *testing.T) {
	p := newPKI(t)
	leaf := certtest.PEM(p.leaf.Cert)
	dir := tempDir(t)
	files := map[string][]byte{
		"upper.PEM":                  leaf,
		"der/leaf.der":               p.leaf.Cert.Raw,
		"der/leaf.cer":               p.leaf.Cert.Raw,
		"a.cert":                     leaf,
		"sniffed/haproxy.bundle":     append(fakeKey("RSA PRIVATE KEY"), leaf...),
		"sniffed/noext":              append([]byte("# managed by hand\n"), leaf...),
		"sniffed/notes.txt":          []byte("nothing to see\n"),
		"sniffed/der-without-ext":    p.leaf.Cert.Raw, // DER is not sniffed
		"sniffed/big.txt":            append(make([]byte, maxSniffSize), leaf...),
		"keys/server.key":            leaf, // key names are never opened, whatever is inside
		"keys/privkey.pem":           leaf,
		"keys/key.pem":               leaf,
		"keys/www-key.pem":           leaf,
		"keys/www_key.pem":           leaf,
		"keys/only-a-key.pem":        fakeKey("PRIVATE KEY"),
		"other/request.pem":          []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
		"other/garbage.der":          []byte{0x30, 0x03, 0x02, 0x01, 0x05},
		"other/empty.crt":            nil,
		".git/objects/leaf.pem":      leaf,
		"node_modules/pkg/ca.pem":    leaf,
		"vendor/lib/ca.pem":          leaf,
		"app/vendor/ca.pem":          leaf,
		"deep/1/2/3/4/5/6/7/ok.pem":  leaf, // 8 levels below the root
		"deep/1/2/3/4/5/6/7/8/x.pem": leaf, // 9
	}
	for name, data := range files {
		write(t, filepath.Join(dir, filepath.FromSlash(name)), data)
	}

	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	want := map[string]map[string]string{
		"upper.PEM":                 {AttrFormat: "pem"},
		"der/leaf.der":              {AttrFormat: "der", AttrKeyInFile: ""},
		"der/leaf.cer":              {AttrFormat: "der"},
		"a.cert":                    {AttrFormat: "pem"},
		"sniffed/haproxy.bundle":    {AttrFormat: "pem", AttrKeyInFile: "RSA PRIVATE KEY", AttrBundleSize: "1"},
		"sniffed/noext":             {AttrFormat: "pem"},
		"deep/1/2/3/4/5/6/7/ok.pem": {AttrFormat: "pem"},
	}
	got := byLocation(t, res.Assets)
	for name, attrs := range want {
		a, ok := got[filepath.Join(dir, filepath.FromSlash(name))]
		if !ok {
			t.Errorf("%s was not found", name)
			continue
		}
		wantAttrs(t, a, attrs)
	}
	if len(got) != len(want) {
		t.Errorf("found %v, want only %d of them", locations(res.Assets), len(want))
	}
	if !strings.Contains(res.Partial, "8 levels down") {
		t.Errorf("partial = %q, want the depth limit mentioned", res.Partial)
	}
}

func TestNamedFile(t *testing.T) {
	p := newPKI(t)
	dir := tempDir(t)
	odd := filepath.Join(dir, "certificate.bin")
	write(t, odd, p.leaf.Cert.Raw)
	missing := filepath.Join(dir, "nope.pem")

	env, log := newEnv(scan.Options{Paths: []string{odd, missing, odd, dir}})
	res := run(t, env)
	// Named twice and found again through its directory: one asset.
	if len(res.Assets) != 1 || res.Assets[0].Location.Path != odd || res.Assets[0].Attr(AttrFormat) != "der" {
		t.Fatalf("assets = %v", locations(res.Assets))
	}
	if res.Partial != "1 given path does not exist" {
		t.Errorf("partial = %q", res.Partial)
	}
	if len(log.lines) != 1 || !strings.Contains(log.lines[0], "nope.pem") {
		t.Errorf("log = %q", log.lines)
	}
}

func TestHomeDisplay(t *testing.T) {
	p := newPKI(t)
	home := tempDir(t)
	write(t, filepath.Join(home, "certs", "site.crt"), certtest.PEM(p.leaf.Cert))

	env, _ := newEnv(scan.Options{Paths: []string{"~/certs"}})
	env.Home = home
	res := run(t, env)
	if len(res.Assets) != 1 {
		t.Fatalf("got %d assets", len(res.Assets))
	}
	a := res.Assets[0]
	if a.Location.Path != "~/certs/site.crt" || a.Attr(AttrFile) != "~/certs/site.crt" {
		t.Errorf("path %q, file %q", a.Location.Path, a.Attr(AttrFile))
	}
}

func TestSystemLocations(t *testing.T) {
	p := newPKI(t)
	leaf := certtest.PEM(p.leaf.Cert)
	chain := certtest.PEM(p.leaf.Cert, p.inter.Cert)
	root := tempDir(t)
	files := map[string][]byte{
		"/etc/letsencrypt/archive/example.org/fullchain1.pem": chain,
		"/etc/letsencrypt/live/example.org/privkey.pem":       fakeKey("PRIVATE KEY"),
		"/etc/letsencrypt/live/README":                        []byte("This directory contains your keys and certificates.\n"),
		"/etc/ssl/private/snakeoil.pem":                       leaf,
		"/etc/ssl/private/combined":                           append(fakeKey("PRIVATE KEY"), leaf...), // not sniffed here
		"/etc/ssl/private/server.key":                         fakeKey("PRIVATE KEY"),
		"/etc/ssl/certs/ISRG_Root_X1.pem":                     leaf, // trust store
		"/etc/ssl/other.pem":                                  leaf, // not a location
		"/etc/nginx/ssl/site.crt":                             leaf,
		"/etc/nginx/nginx.conf":                               []byte("ssl_certificate /etc/nginx/ssl/site.crt;\n"),
		"/etc/apache2/ssl/site.pem":                           leaf,
		"/etc/httpd/conf/server.crt":                          leaf,
		"/etc/caddy/certs/site.pem":                           leaf,
		"/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/example.org/example.org.crt": chain,
		"/etc/haproxy/certs/site.pem.ecdsa":      append(append([]byte{}, chain...), fakeKey("EC PRIVATE KEY")...),
		"/etc/pki/tls/certs/localhost.crt":       leaf,
		"/etc/pki/tls/certs/ca-bundle.crt":       leaf,
		"/etc/pki/tls/certs/ca-bundle.trust.crt": leaf,
		"/usr/local/etc/nginx/site.cert":         leaf,
		"/opt/homebrew/etc/nginx/site.cer":       p.leaf.Cert.Raw,
		"/etc/kubernetes/pki/apiserver.crt":      leaf,
		"/etc/kubernetes/pki/apiserver.key":      fakeKey("RSA PRIVATE KEY"),
		"/etc/kubernetes/pki/etcd/ca.crt":        certtest.PEM(p.root.Cert),
	}
	for name, data := range files {
		write(t, filepath.Join(root, filepath.FromSlash(name)), data)
	}
	// certbot's live directory holds links into the archive.
	link := filepath.Join(root, "etc/letsencrypt/live/example.org/fullchain.pem")
	if err := os.Symlink("../../archive/example.org/fullchain1.pem", link); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	// A link to a directory is not followed.
	if err := os.Symlink(filepath.Join(root, "etc/ssl/certs"), filepath.Join(root, "etc/nginx/trusted")); err != nil {
		t.Fatal(err)
	}

	env, _ := newEnv(scan.Options{System: true})
	env.Root = root
	res := run(t, env)
	if res.Partial != "" || res.Skipped != "" {
		t.Errorf("partial=%q skipped=%q", res.Partial, res.Skipped)
	}
	want := []string{
		"/etc/letsencrypt/live/example.org/fullchain.pem (certificate 1 of 2)",
		"/etc/letsencrypt/live/example.org/fullchain.pem (certificate 2 of 2)",
		"/etc/ssl/private/snakeoil.pem",
		"/etc/nginx/ssl/site.crt",
		"/etc/apache2/ssl/site.pem",
		"/etc/httpd/conf/server.crt",
		"/etc/caddy/certs/site.pem",
		"/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/example.org/example.org.crt (certificate 1 of 2)",
		"/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/example.org/example.org.crt (certificate 2 of 2)",
		"/etc/haproxy/certs/site.pem.ecdsa (certificate 1 of 2)",
		"/etc/haproxy/certs/site.pem.ecdsa (certificate 2 of 2)",
		"/etc/pki/tls/certs/localhost.crt",
		"/usr/local/etc/nginx/site.cert",
		"/opt/homebrew/etc/nginx/site.cer",
		"/etc/kubernetes/pki/apiserver.crt",
		"/etc/kubernetes/pki/etcd/ca.crt",
	}
	if got := locations(res.Assets); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("locations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	got := byLocation(t, res.Assets)
	wantAttrs(t, got[want[0]], map[string]string{
		AttrOrigin: "system", AttrFile: "/etc/letsencrypt/live/example.org/fullchain.pem", x509util.AttrSigBy: "ECDSA-P256",
	})
	wantAttrs(t, got[want[9]], map[string]string{AttrKeyInFile: "EC PRIVATE KEY", AttrFormat: "pem"})

	// The same tree with system locations off and one of them given as a
	// path: only that one, and marked as the user's choice. The trust store
	// is scanned when it is asked for by name.
	env, _ = newEnv(scan.Options{Paths: []string{filepath.Join(root, "etc/ssl/certs"), filepath.Join(root, "etc/ssl")}})
	env.Root = root
	res = run(t, env)
	wantPaths := []string{"/etc/ssl/certs/ISRG_Root_X1.pem", "/etc/ssl/other.pem", "/etc/ssl/private/snakeoil.pem", "/etc/ssl/private/combined"}
	found := locations(res.Assets)
	if len(found) != len(wantPaths) {
		t.Errorf("paths: got %v, want %v", found, wantPaths)
	}
	for _, w := range wantPaths {
		a, ok := byLocation(t, res.Assets)[w]
		if !ok {
			t.Errorf("%s was not found in %v", w, found)
			continue
		}
		wantAttrs(t, a, map[string]string{AttrOrigin: "path"})
	}
}

func TestTrustStoreNotEnteredFromAbove(t *testing.T) {
	p := newPKI(t)
	root := tempDir(t)
	write(t, filepath.Join(root, "etc/ssl/certs/ca.pem"), certtest.PEM(p.root.Cert))
	write(t, filepath.Join(root, "etc/ssl/site.pem"), certtest.PEM(p.leaf.Cert))

	env, _ := newEnv(scan.Options{Paths: []string{filepath.Join(root, "etc")}})
	env.Root = root
	res := run(t, env)
	if got := locations(res.Assets); len(got) != 1 || got[0] != "/etc/ssl/site.pem" {
		t.Errorf("locations = %v", got)
	}
}

func TestUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits do not stop this user")
	}
	p := newPKI(t)
	dir := tempDir(t)
	write(t, filepath.Join(dir, "ok.pem"), certtest.PEM(p.leaf.Cert))
	locked := filepath.Join(dir, "locked.pem")
	write(t, locked, certtest.PEM(p.leaf.Cert))
	closed := filepath.Join(dir, "closed")
	write(t, filepath.Join(closed, "inside.pem"), certtest.PEM(p.leaf.Cert))
	for path, mode := range map[string]os.FileMode{locked: 0, closed: 0} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })

	env, log := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	if len(res.Assets) != 1 || res.Assets[0].Location.Path != filepath.Join(dir, "ok.pem") {
		t.Errorf("assets = %v", locations(res.Assets))
	}
	if res.Partial != "2 files or directories could not be read" {
		t.Errorf("partial = %q", res.Partial)
	}
	text := strings.Join(log.lines, "\n")
	if !strings.Contains(text, "locked.pem: permission denied") || !strings.Contains(text, "closed: permission denied") {
		t.Errorf("log = %q", text)
	}
}

func TestMalformedAndUnsupported(t *testing.T) {
	p := newPKI(t)
	dir := tempDir(t)
	// A certificate crypto/x509 refuses is still reported, from its outer
	// structure.
	brainpool, err := os.ReadFile(filepath.Join("..", "..", "x509util", "testdata", "brainpoolP256r1.cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "brainpool.pem"), brainpool)
	// A block that says CERTIFICATE and holds something else, next to a
	// real one.
	junk := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER at all")})
	write(t, filepath.Join(dir, "mixed.pem"), append(junk, certtest.PEM(p.leaf.Cert)...))
	// Truncated in the middle of the base64.
	whole := certtest.PEM(p.leaf.Cert)
	write(t, filepath.Join(dir, "truncated.pem"), whole[:len(whole)/2])
	write(t, filepath.Join(dir, "truncated.der"), p.leaf.Cert.Raw[:len(p.leaf.Cert.Raw)/2])
	write(t, filepath.Join(dir, "huge.pem"), make([]byte, maxFileSize+1))

	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	got := byLocation(t, res.Assets)
	if len(got) != 2 {
		t.Fatalf("assets = %v", locations(res.Assets))
	}
	bp := got[filepath.Join(dir, "brainpool.pem")]
	if keyRaw(bp) != "ECDSA-brainpoolP256r1" || bp.Attr(x509util.AttrParseError) == "" || bp.Attr(x509util.AttrDaysLeft) == "" {
		t.Errorf("brainpool: key %q, attrs %v", keyRaw(bp), bp.Attrs)
	}
	mixed := got[filepath.Join(dir, "mixed.pem")+" (certificate 2 of 2)"]
	wantAttrs(t, mixed, map[string]string{AttrBundleIndex: "2", AttrBundleSize: "2"})
	if keyRaw(mixed) != "Ed25519" {
		t.Errorf("mixed: %+v", mixed)
	}
	want := "1 file is larger than 4 MiB and was not read; 1 certificate block could not be decoded"
	if res.Partial != want {
		t.Errorf("partial = %q, want %q", res.Partial, want)
	}
}

func TestSameCertificateTwiceInOneFile(t *testing.T) {
	p := newPKI(t)
	dir := tempDir(t)
	write(t, filepath.Join(dir, "twice.pem"), certtest.PEM(p.leaf.Cert, p.leaf.Cert))
	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	if len(res.Assets) != 2 || res.Assets[0].ID == res.Assets[1].ID {
		t.Errorf("assets = %+v", res.Assets)
	}
}

func TestFileLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("creates 20,000 files")
	}
	p := newPKI(t)
	dir := tempDir(t)
	for i := 0; i < maxFiles; i++ {
		// Empty files are not opened, so the loop costs only the directory read.
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("a%05d.go", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "z-last.pem"), certtest.PEM(p.leaf.Cert))
	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res := run(t, env)
	if len(res.Assets) != 0 || !strings.Contains(res.Partial, "stopped after 20000 files") {
		t.Errorf("assets=%d partial=%q", len(res.Assets), res.Partial)
	}
}

func TestCancelled(t *testing.T) {
	p := newPKI(t)
	dir := tempDir(t)
	write(t, filepath.Join(dir, "a.pem"), certtest.PEM(p.leaf.Cert))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env, _ := newEnv(scan.Options{Paths: []string{dir}})
	res, err := (&Scanner{}).Scan(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 0 || !strings.Contains(res.Partial, "cancelled") {
		t.Errorf("assets=%d partial=%q", len(res.Assets), res.Partial)
	}
}

func TestClassify(t *testing.T) {
	system := rootOptions{origin: OriginSystem}
	user := rootOptions{origin: OriginPath}
	namesOnly := rootOptions{origin: OriginSystem, namesOnly: true}
	tests := []struct {
		name string
		size int64
		opts rootOptions
		want fileKind
	}{
		{"fullchain.pem", 100, user, byName},
		{"SERVER.CRT", 100, user, byName},
		{"a.cer", 100, user, byName},
		{"a.der", 100, user, byName},
		{"a.cert", 100, user, byName},
		{"a.pem", maxFileSize + 1, user, byName}, // the size is checked by the caller
		{"chain", 100, user, bySniffing},
		{"main.go", 100, user, bySniffing},
		{"chain", 0, user, notCandidate},
		{"chain", maxSniffSize, user, bySniffing},
		{"chain", maxSniffSize + 1, user, notCandidate},
		{"chain", 100, namesOnly, notCandidate},
		{"a.pem", 100, namesOnly, byName},
		{"server.key", 100, user, notCandidate},
		{"Server.KEY", 100, user, notCandidate},
		{"privkey.pem", 100, user, notCandidate},
		{"privkey1.pem", 100, user, notCandidate},
		{"key.pem", 100, user, notCandidate},
		{"tls-key.pem", 100, user, notCandidate},
		{"tls_key.pem", 100, user, notCandidate},
		{"tls.key.pem", 100, user, notCandidate},
		{"monkey.pem", 100, user, byName},
		{"ca-bundle.crt", 100, system, notCandidate},
		{"ca-bundle.trust.crt", 100, system, notCandidate},
		{"ca-certificates.crt", 100, system, notCandidate},
		{"tls-ca-bundle.pem", 100, system, notCandidate},
		{"ca-bundle.crt", 100, user, byName},
	}
	for _, tc := range tests {
		if got := classify(tc.name, tc.size, tc.opts); got != tc.want {
			t.Errorf("classify(%q, %d, %+v) = %d, want %d", tc.name, tc.size, tc.opts, got, tc.want)
		}
	}
}

func TestPartialWording(t *testing.T) {
	tests := []struct {
		s    stats
		want string
	}{
		{stats{}, ""},
		{stats{unreadable: 1}, "1 file or directory could not be read"},
		{stats{unreadable: 3, missing: 2}, "3 files or directories could not be read; 2 given paths do not exist"},
		{stats{truncated: 1, assetLimit: true}, "1 file holds more certificates than are reported for one file; the report stops at 20000 certificates"},
	}
	for _, tc := range tests {
		if got := tc.s.partial(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.s, got, tc.want)
		}
	}
}

// FuzzFile feeds arbitrary bytes through the whole file path: sniffing,
// decoding, asset building and chain linking.
func FuzzFile(f *testing.F) {
	p := newPKI(f)
	chain := certtest.PEM(p.leaf.Cert, p.inter.Cert)
	f.Add(chain, true)
	f.Add(chain[:len(chain)/3], true)
	f.Add(p.leaf.Cert.Raw, false)
	f.Add(p.leaf.Cert.Raw[:40], false)
	f.Add(append(fakeKey("PRIVATE KEY"), chain...), true)
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), true)
	f.Add([]byte{0x30, 0x80}, false)
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte, sniff bool) {
		path := filepath.Join(dir, "input.pem")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		env, _ := newEnv(scan.Options{})
		r := &reader{env: env, stats: &stats{}}
		assets := r.assets(candidate{path: path, size: int64(len(data)), sniff: sniff, origin: OriginPath})
		seen := map[string]bool{}
		for _, a := range assets {
			if a.Kind != model.KindCertificate || len(a.Algorithms) != 2 || a.Location.Path != path {
				t.Fatalf("malformed asset %+v", a)
			}
			if seen[a.ID] {
				t.Fatalf("ID %s repeated", a.ID)
			}
			seen[a.ID] = true
			if a.Attr(AttrBundleIndex) == "" || a.Attr(x509util.AttrSHA256) == "" {
				t.Fatalf("attrs missing: %v", a.Attrs)
			}
		}
	})
}
