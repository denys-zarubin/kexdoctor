package tlsrules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/policy"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

// testNow is 97 days before 2027-03-15 at midnight, 96 whole days at noon.
var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var allPolicies = []string{"baseline", "kex-only", "nsa-2026-12", "cnsa-2.0"}

var allPQ = []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024"}

func loadPolicy(t testing.TB, id string) *policy.Policy {
	t.Helper()
	p, err := policy.Load(id)
	if err != nil {
		t.Fatalf("load policy %s: %v", id, err)
	}
	return p
}

// evaluate runs the registered rules of this package and returns their
// findings as the engine would deliver them.
func evaluate(t testing.TB, policyID string, now time.Time, assets []model.Asset) []model.Finding {
	t.Helper()
	mine := map[string]bool{}
	for _, r := range ruleSet() {
		mine[r.ID] = true
	}
	var out []model.Finding
	for _, f := range rules.Evaluate(loadPolicy(t, policyID), assets, now) {
		if mine[f.RuleID] {
			out = append(out, f)
		}
	}
	return out
}

func byRule(fs []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.RuleID == id {
			out = append(out, f)
		}
	}
	return out
}

func ruleIDs(fs []model.Finding) string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, ",")
}

// text returns everything a person reads in a finding.
func text(f model.Finding) string {
	parts := []string{f.Title, f.Why}
	parts = append(parts, f.Evidence...)
	if f.Fix != nil {
		parts = append(parts, f.Fix.Summary, f.Fix.Verify)
		parts = append(parts, f.Fix.Breaks...)
		for _, s := range f.Fix.Steps {
			parts = append(parts, s.Text, s.Command, s.File, s.Patch)
		}
	}
	return strings.Join(parts, "\n")
}

type epOpt func(*model.Asset)

// ep builds a tls-endpoint asset the way tlsscan documents it.
func ep(host string, opts ...epOpt) model.Asset {
	a := model.Asset{
		ID:       model.NewAssetID(model.KindTLSEndpoint, host),
		Kind:     model.KindTLSEndpoint,
		Name:     host,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Host: host},
		Scanner:  "tls",
		Attrs:    map[string]string{"target": strings.TrimSuffix(host, ":443"), "verified": "true", "hello_retry": "false", "ip": "203.0.113.7"},
	}
	if h := strings.Split(host, ":")[0]; h != "" {
		a.Attrs["sni"] = h
	}
	for _, o := range opts {
		o(&a)
	}
	return a
}

func algos(a *model.Asset, scheme model.Scheme, role model.Role, raws ...string) {
	for _, r := range raws {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: r, Scheme: scheme, Role: role})
	}
}

// tls13 records a TLS 1.3 handshake with the given group.
func tls13(group string) epOpt {
	return func(a *model.Asset) {
		algos(a, model.SchemeTLSVersion, model.RoleNegotiated, "TLS 1.3")
		algos(a, model.SchemeTLSVersion, model.RoleSupported, "TLS 1.3", "TLS 1.2")
		algos(a, model.SchemeTLSVersion, model.RoleRejected, "TLS 1.1")
		algos(a, model.SchemeTLSGroup, model.RoleNegotiated, group)
		algos(a, model.SchemeTLSCipher, model.RoleNegotiated, "TLS_AES_128_GCM_SHA256")
		a.Attrs["tls13"] = "true"
		a.Attrs["min_version"] = "TLS 1.2"
	}
}

// tls12 records a handshake below TLS 1.3. group may be "".
func tls12(version, group string, alsoAccepted ...string) epOpt {
	return func(a *model.Asset) {
		algos(a, model.SchemeTLSVersion, model.RoleNegotiated, version)
		algos(a, model.SchemeTLSVersion, model.RoleSupported, append([]string{version}, alsoAccepted...)...)
		cipher := "TLS_RSA_WITH_AES_128_GCM_SHA256"
		if group != "" {
			algos(a, model.SchemeTLSGroup, model.RoleNegotiated, group)
			cipher = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		}
		algos(a, model.SchemeTLSCipher, model.RoleNegotiated, cipher)
		a.Attrs["tls13"] = "false"
	}
}

func accepts(groups ...string) epOpt {
	return func(a *model.Asset) { algos(a, model.SchemeTLSGroup, model.RoleSupported, groups...) }
}

func refuses(groups ...string) epOpt {
	return func(a *model.Asset) { algos(a, model.SchemeTLSGroup, model.RoleRejected, groups...) }
}

func attr(k, v string) epOpt {
	return func(a *model.Asset) {
		if v == "" {
			delete(a.Attrs, k)
			return
		}
		a.Attrs[k] = v
	}
}

func failed(msg string) epOpt {
	return func(a *model.Asset) {
		a.Algorithms = nil
		a.Attrs = map[string]string{"target": a.Attrs["target"], "error": msg}
	}
}

// certSpec describes a certificate for the tests.
type certSpec struct {
	cn, issuer string
	org        string
	key        string
	bits       int
	sig        string
	ca, self   bool
	usage      model.Usage
}

func (s certSpec) sha() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s|%s", s.cn, s.key, s.bits, s.sig, s.issuer)))
	return hex.EncodeToString(sum[:])
}

func (s certSpec) asset() model.Asset {
	subject := "CN=" + s.cn
	if s.org != "" {
		subject += ",O=" + s.org
	}
	issuer := "CN=" + s.issuer
	if s.self {
		issuer = subject
	}
	sig := s.sig
	if sig == "" {
		sig = "ECDSA-SHA384"
	}
	usage := s.usage
	if usage == "" {
		usage = model.UsageAuthentication
		if s.ca {
			usage = model.UsageSigning
		}
	}
	return model.Asset{
		Kind:  model.KindCertificate,
		Name:  s.cn,
		Usage: usage,
		Algorithms: []model.Algorithm{
			{Raw: s.key, Scheme: model.SchemeX509Key, Role: model.RoleKey, Bits: s.bits},
			{Raw: sig, Scheme: model.SchemeX509Sig, Role: model.RoleSignature},
		},
		Attrs: map[string]string{
			"subject":     subject,
			"issuer":      issuer,
			"serial":      "4a1f09",
			"not_after":   "2027-02-20T00:00:00Z",
			"is_ca":       fmt.Sprint(s.ca),
			"self_signed": fmt.Sprint(s.self),
			"sha256":      s.sha(),
		},
	}
}

// served places a chain behind an endpoint as tlsscan does: leaf first,
// "root" for a self-issued certificate that is not first. anchor says that
// the last certificate was appended from the trust store.
func served(host string, anchor bool, chain ...certSpec) []model.Asset {
	var out []model.Asset
	n := 0
	for i, s := range chain {
		a := s.asset()
		pos := "leaf"
		switch {
		case i == 0:
		case s.self:
			pos = "root"
		default:
			n++
			pos = fmt.Sprintf("intermediate %d", n)
		}
		a.Scanner = "tls"
		a.Location = model.Location{Host: host, Detail: pos}
		a.ID = model.NewAssetID(model.KindCertificate, s.sha(), host)
		a.Attrs["chain_position"] = pos
		a.Attrs["endpoint"] = host
		a.Attrs["source"] = "server"
		if anchor && i == len(chain)-1 {
			a.Attrs["source"] = "trust-store"
		}
		out = append(out, a)
	}
	return out
}

// onDisk places certificates in one file as certscan does.
func onDisk(path string, certs ...certSpec) []model.Asset {
	var out []model.Asset
	for i, s := range certs {
		a := s.asset()
		a.Scanner = "certs"
		a.Location = model.Location{Path: path}
		if len(certs) > 1 {
			a.Location.Detail = fmt.Sprintf("certificate %d of %d", i+1, len(certs))
		}
		a.ID = model.NewAssetID(model.KindCertificate, s.sha(), path, fmt.Sprint(i))
		a.Attrs["file"] = path
		a.Attrs["format"] = "pem"
		a.Attrs["bundle_index"] = fmt.Sprint(i + 1)
		a.Attrs["bundle_size"] = fmt.Sprint(len(certs))
		a.Attrs["origin"] = "path"
		out = append(out, a)
	}
	return out
}

func join(parts ...[]model.Asset) []model.Asset {
	var out []model.Asset
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Certificates used across the tests. Names and key types follow the chains
// measured in .research/03-tls-webpki.md.
var (
	leafP256   = certSpec{cn: "example.com", issuer: "WE1", key: "ECDSA-P256", sig: "ECDSA-SHA256"}
	leafP384   = certSpec{cn: "p384.example.com", issuer: "YE1", key: "ECDSA-P384"}
	leafLE     = certSpec{cn: "le.example.com", issuer: "YE1", key: "ECDSA-P256"}
	leafRSA    = certSpec{cn: "rsa.example.com", issuer: "YR1", key: "RSA", bits: 2048, sig: "SHA256-RSA"}
	we1        = certSpec{cn: "WE1", org: "Google Trust Services", issuer: "GTS Root R4", key: "ECDSA-P256", ca: true}
	gtsR4      = certSpec{cn: "GTS Root R4", org: "Google Trust Services LLC", key: "ECDSA-P384", ca: true, self: true}
	ye1        = certSpec{cn: "YE1", org: "Let's Encrypt", issuer: "Root YE", key: "ECDSA-P384", ca: true}
	rootYE     = certSpec{cn: "Root YE", org: "ISRG", key: "ECDSA-P384", ca: true, self: true}
	yr1        = certSpec{cn: "YR1", org: "Let's Encrypt", issuer: "Root YR", key: "RSA", bits: 2048, sig: "SHA256-RSA", ca: true}
	amazonM    = certSpec{cn: "Amazon ECDSA 384 M02", org: "Amazon", issuer: "Amazon Root CA 3", key: "ECDSA-P384", sig: "ECDSA-SHA256", ca: true}
	amazonR3   = certSpec{cn: "Amazon Root CA 3", org: "Amazon", key: "ECDSA-P256", sig: "ECDSA-SHA256", ca: true, self: true}
	e36        = certSpec{cn: "Sectigo Public Server Authentication CA DV E36", org: "Sectigo Limited", issuer: "Sectigo Public Server Authentication Root E46", key: "ECDSA-P256", ca: true}
	ghLeaf     = certSpec{cn: "github.com", issuer: "Sectigo Public Server Authentication CA DV E36", key: "ECDSA-P256", sig: "ECDSA-SHA256"}
	privRoot   = certSpec{cn: "Example Internal Root", org: "Example", key: "ECDSA-P256", sig: "ECDSA-SHA256", ca: true, self: true}
	privRSA    = certSpec{cn: "kubernetes", key: "RSA", bits: 2048, sig: "SHA256-RSA", ca: true, self: true}
	privEd     = certSpec{cn: "Example Ed25519 Issuing CA", issuer: "Example Internal Root", key: "Ed25519", sig: "ECDSA-SHA256", ca: true}
	leafSmall  = certSpec{cn: "old.example.com", issuer: "Old CA", key: "RSA", bits: 1024, sig: "SHA256-RSA"}
	leafSHA1   = certSpec{cn: "sha1.example.com", issuer: "Old CA", key: "RSA", bits: 2048, sig: "SHA1-RSA"}
	rootSHA1   = certSpec{cn: "Old Root", key: "RSA", bits: 2048, sig: "SHA1-RSA", ca: true, self: true}
	rootSmall  = certSpec{cn: "Tiny Root", key: "RSA", bits: 1024, sig: "SHA256-RSA", ca: true, self: true}
	compositeC = certSpec{cn: "Composite CA", issuer: "GTS Root R4", key: "MLDSA65-ECDSA-P256-SHA512", sig: "ML-DSA-65", ca: true}
	selfLeaf   = certSpec{cn: "nas.example.internal", key: "ECDSA-P256", sig: "ECDSA-SHA256", self: true}
)

// hybridServer is a server set up as the browsers ask: hybrid first, classical
// fallback kept.
func hybridServer(host string) model.Asset {
	return ep(host, tls13("X25519MLKEM768"),
		accepts("X25519MLKEM768", "x25519", "secp384r1", "secp256r1"),
		refuses("SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024", "secp521r1"),
		attr("classical_fallback", "x25519"))
}

// classicalServer accepts no post-quantum group.
func classicalServer(host string) model.Asset {
	return ep(host, tls13("x25519"), accepts("x25519", "secp256r1"), refuses(allPQ...))
}

// scenarios is every asset set the tests use, for the checks that run over
// all finding texts.
func scenarios() map[string][]model.Asset {
	many := []certSpec{}
	for i := 0; i < 25; i++ {
		many = append(many, certSpec{cn: fmt.Sprintf("Public Root %02d", i), key: "ECDSA-P256", sig: "SHA1-RSA", ca: true, self: true})
	}
	many = append(many, rootSmall)
	return map[string][]model.Asset{
		"classical":        {classicalServer("example.com:443")},
		"hybrid":           {hybridServer("example.com:443")},
		"prefers":          {ep("example.com:443", tls13("x25519"), accepts("X25519MLKEM768", "x25519"), refuses("SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024"))},
		"prefers-other":    {ep("example.com:443", tls13("x25519"), accepts("SecP256r1MLKEM768", "x25519"), refuses("X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"))},
		"p384-only":        {ep("example.com:443", tls13("secp384r1"), accepts("secp384r1"), refuses(allPQ...))},
		"hello-failed":     {ep("example.com:443", tls13("x25519"), accepts("x25519"), refuses(allPQ...), attr("pq_hello_error", "timeout"))},
		"inconclusive":     {ep("example.com:443", tls13("x25519"), attr("probe_errors", "X25519MLKEM768: timeout; remaining probes skipped: 2 probes timed out"))},
		"tls12":            {ep("legacy.example.com:443", tls12("TLS 1.2", "secp256r1", "TLS 1.1", "TLS 1.0"), accepts("secp256r1"))},
		"tls12-rsa":        {ep("legacy.example.com:443", tls12("TLS 1.2", ""))},
		"error":            {ep("down.example.com:443", failed("connect: connection refused"))},
		"github":           join([]model.Asset{classicalServer("github.com:443")}, served("github.com:443", false, ghLeaf, e36)),
		"target-accepted":  {ep("example.com:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "x25519"))},
		"target-unknown":   {ep("example.com:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768", "x25519"), attr("probe_errors", "SecP384r1MLKEM1024: timeout"))},
		"smtp":             {ep("mail.example.com:25", tls13("x25519"), accepts("x25519"), refuses(allPQ...), attr("starttls", "smtp"), attr("target", "smtp://mail.example.com"))},
		"odd-target":       {ep("example.com:443", tls13("x25519"), accepts("x25519"), refuses(allPQ...), attr("target", "example.com; rm -rf $HOME"))},
		"chain-gts":        join([]model.Asset{hybridServer("example.com:443")}, served("example.com:443", true, leafP256, we1, gtsR4)),
		"chain-unverified": join([]model.Asset{ep("example.com:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768"), attr("verified", "false"), attr("verify_error", "x509: certificate signed by unknown authority"))}, served("example.com:443", false, leafP256, we1)),
		"chain-le":         join([]model.Asset{hybridServer("le.example.com:443")}, served("le.example.com:443", true, leafLE, ye1, rootYE)),
		"chain-clean":      join([]model.Asset{hybridServer("p384.example.com:443")}, served("p384.example.com:443", true, leafP384, ye1, rootYE)),
		"chain-rsa":        join([]model.Asset{hybridServer("rsa.example.com:443")}, served("rsa.example.com:443", false, leafRSA, yr1)),
		"chain-no-root":    join([]model.Asset{hybridServer("example.com:443")}, served("example.com:443", false, leafP256, we1)),
		"chain-root-p256":  join([]model.Asset{hybridServer("p384.example.com:443")}, served("p384.example.com:443", true, leafP384, amazonM, amazonR3)),
		"chain-two-hosts": join(
			[]model.Asset{hybridServer("example.com:443")}, served("example.com:443", true, leafP256, we1, gtsR4),
			[]model.Asset{hybridServer("www.example.com:443")}, served("www.example.com:443", true, leafP256, we1, gtsR4)),
		"chain-composite": join([]model.Asset{hybridServer("p384.example.com:443")}, served("p384.example.com:443", true, leafP384, compositeC, gtsR4)),
		"chain-and-files": join(
			[]model.Asset{hybridServer("example.com:443")}, served("example.com:443", true, leafP256, we1, gtsR4),
			onDisk("/etc/letsencrypt/live/example.com/fullchain.pem", leafP256, we1),
			onDisk("/etc/letsencrypt/live/example.com/chain.pem", we1),
			onDisk("/etc/letsencrypt/live/example.com/cert.pem", leafP256)),
		"files": join(
			onDisk("/etc/letsencrypt/live/example.com/fullchain.pem", leafP256, we1),
			onDisk("/etc/letsencrypt/live/example.com/chain.pem", we1),
			onDisk("/etc/letsencrypt/live/example.com/cert.pem", leafP256)),
		"private-root":  onDisk("/etc/pki/internal/ca.crt", privRoot),
		"private-rsa":   onDisk("/etc/kubernetes/pki/ca.crt", privRSA),
		"private-ed":    onDisk("~/pki/issuing.crt", privEd),
		"private-chain": onDisk("~/pki/server chain.pem", selfLeafIssued(), privRoot),
		"legacy": join(
			onDisk("~/certs/old.crt", leafSmall),
			onDisk("~/certs/sha1.crt", leafSHA1),
			onDisk("~/certs/oldroot.crt", rootSHA1),
			onDisk("~/certs/tinyroot.crt", rootSmall)),
		"expired": expire(join(
			onDisk("~/old/fullchain.pem", leafP256, we1),
			onDisk("~/old/small.crt", leafSmall),
			onDisk("~/old/ca.crt", privRoot))),
		"legacy-served": join([]model.Asset{hybridServer("old.example.com:443")}, served("old.example.com:443", false, leafSmall)),
		"trust-bundle":  onDisk("~/bundle/ca-certificates.crt", many...),
		"self-signed":   join([]model.Asset{ep("nas.example.internal:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768"), attr("verified", "false"))}, served("nas.example.internal:443", false, selfLeaf)),
		"same-address": join(
			[]model.Asset{ep("192.0.2.10:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768"), attr("sni", "a.example.com"), attr("leaf_sha256", leafP384.sha()))},
			served("192.0.2.10:443", true, leafP384, ye1, rootYE),
			[]model.Asset{func() model.Asset {
				a := ep("192.0.2.10:443", tls13("X25519MLKEM768"), accepts("X25519MLKEM768"), attr("sni", "b.example.com"), attr("leaf_sha256", leafP256.sha()))
				a.ID = model.NewAssetID(model.KindTLSEndpoint, "192.0.2.10:443", "b.example.com")
				a.Location.Detail = "server name b.example.com"
				return a
			}()},
			served("192.0.2.10:443", true, leafP256, we1, gtsR4)),
	}
}

// selfLeafIssued is a leaf issued by the private root.
func selfLeafIssued() certSpec {
	return certSpec{cn: "app.example.internal", issuer: "Example Internal Root", key: "ECDSA-P384", sig: "ECDSA-SHA256"}
}

// expire marks certificates as expired three days before the scan.
func expire(assets []model.Asset) []model.Asset {
	for i := range assets {
		assets[i].Attrs["days_left"] = "-3"
	}
	return assets
}
