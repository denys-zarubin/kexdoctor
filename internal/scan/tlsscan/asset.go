package tlsscan

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/x509util"
)

// Attribute keys on tls-endpoint assets. doc.go says what each one means.
const (
	AttrTarget              = "target"
	AttrSNI                 = "sni"
	AttrIP                  = "ip"
	AttrStartTLS            = "starttls"
	AttrALPN                = "alpn"
	AttrVerified            = "verified"
	AttrVerifyError         = "verify_error"
	AttrHelloRetry          = "hello_retry"
	AttrTLS13               = "tls13"
	AttrTLS12Accepted       = "tls12_accepted"
	AttrTLS11Accepted       = "tls11_accepted"
	AttrTLS10Accepted       = "tls10_accepted"
	AttrMinVersion          = "min_version"
	AttrClassicalFallback   = "classical_fallback"
	AttrClientCertRequested = "client_cert_requested"
	AttrHandshakeError      = "handshake_error"
	AttrPQHelloError        = "pq_hello_error"
	AttrProbeErrors         = "probe_errors"
	AttrError               = "error"
	AttrLeafSHA256          = "leaf_sha256"
	AttrChainLength         = "chain_length"
)

// Attribute keys this scanner adds to certificate assets.
const (
	AttrChainPosition = "chain_position"
	AttrEndpoint      = "endpoint"
	AttrSource        = "source"
)

// Values of the source attribute.
const (
	SourceServer     = "server"      // sent by the server in the handshake
	SourceTrustStore = "trust-store" // not sent; the trust anchor the chain verified to
)

// assets turns what was learned about one target into its endpoint asset
// followed by one certificate asset per chain certificate.
func (ep *endpoint) assets(now time.Time) []model.Asset {
	a := ep.newAsset()
	if ep.err != "" {
		a.SetAttr(AttrError, ep.err)
		return []model.Asset{a}
	}
	ep.setAlgorithms(&a)
	ep.setAttrs(&a)
	return append([]model.Asset{a}, ep.certificateAssets(now)...)
}

// newAsset fills in what is known before any connection is made.
func (ep *endpoint) newAsset() model.Asset {
	t := ep.target
	name := t.addr()
	var detail []string
	if t.proto != "" {
		name += " (" + t.proto + ")"
		detail = append(detail, "starttls "+t.proto)
	}
	if t.serverName != "" {
		detail = append(detail, "server name "+t.serverName)
	}
	a := model.Asset{
		ID:       model.NewAssetID(model.KindTLSEndpoint, t.key()),
		Kind:     model.KindTLSEndpoint,
		Name:     name,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Host: t.addr(), Detail: strings.Join(detail, ", ")},
		Scanner:  Name,
	}
	a.SetAttr(AttrTarget, printable(t.raw))
	a.SetAttr(AttrSNI, t.sni())
	a.SetAttr(AttrStartTLS, t.proto)
	a.SetAttr(AttrIP, ep.ip)
	return a
}

func (ep *endpoint) setAlgorithms(a *model.Asset) {
	add := func(scheme model.Scheme, role model.Role, raw string) {
		a.Algorithms = append(a.Algorithms, model.Algorithm{Raw: raw, Scheme: scheme, Role: role})
	}
	add(model.SchemeTLSVersion, model.RoleNegotiated, tls.VersionName(ep.state.Version))
	for _, v := range ep.versions {
		if v.accepted {
			add(model.SchemeTLSVersion, model.RoleSupported, tls.VersionName(v.version))
		}
	}
	for _, v := range ep.versions {
		if !v.accepted {
			add(model.SchemeTLSVersion, model.RoleRejected, tls.VersionName(v.version))
		}
	}
	// CurveID is zero for a TLS 1.2 cipher suite with RSA key exchange:
	// there is no group to report.
	if g := ep.state.CurveID; g != 0 {
		add(model.SchemeTLSGroup, model.RoleNegotiated, groupName(g))
	}
	for _, g := range ep.groups {
		if g.accepted {
			add(model.SchemeTLSGroup, model.RoleSupported, groupName(g.group))
		}
	}
	for _, g := range ep.groups {
		if !g.accepted {
			add(model.SchemeTLSGroup, model.RoleRejected, groupName(g.group))
		}
	}
	add(model.SchemeTLSCipher, model.RoleNegotiated, tls.CipherSuiteName(ep.state.CipherSuite))
}

func (ep *endpoint) setAttrs(a *model.Asset) {
	a.SetAttr(AttrALPN, ep.state.NegotiatedProtocol)
	a.SetAttr(AttrVerified, strconv.FormatBool(ep.verified))
	a.SetAttr(AttrVerifyError, ep.verifyErr)
	a.SetAttr(AttrHelloRetry, strconv.FormatBool(ep.state.HelloRetryRequest))
	a.SetAttr(AttrTLS13, strconv.FormatBool(ep.state.Version == tls.VersionTLS13))
	a.SetAttr(AttrClassicalFallback, ep.classicalFallback)
	if ep.certRequested {
		a.SetAttr(AttrClientCertRequested, "true")
	}
	a.SetAttr(AttrHandshakeError, ep.handshakeErr)
	a.SetAttr(AttrPQHelloError, ep.pqHelloErr)
	a.SetAttr(AttrProbeErrors, strings.Join(ep.probeErrors, "; "))

	var lowest uint16
	for _, v := range ep.versions {
		if key := versionAttr(v.version); key != "" {
			a.SetAttr(key, strconv.FormatBool(v.accepted))
		}
		if v.accepted && (lowest == 0 || v.version < lowest) {
			lowest = v.version
		}
	}
	if lowest != 0 {
		a.SetAttr(AttrMinVersion, tls.VersionName(lowest))
	}

	peers := ep.state.PeerCertificates
	a.SetAttr(AttrChainLength, strconv.Itoa(len(peers)))
	if len(peers) > 0 {
		a.SetAttr(AttrLeafSHA256, x509util.Fingerprint(peers[0].Raw))
	}
}

func versionAttr(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return AttrTLS12Accepted
	case tls.VersionTLS11:
		return AttrTLS11Accepted
	case tls.VersionTLS10:
		return AttrTLS10Accepted
	}
	return ""
}

// certificateAssets describes every certificate the server sent, in the
// order sent, followed by the trust anchor when the chain verified and the
// server (as is usual) did not send it.
func (ep *endpoint) certificateAssets(now time.Time) []model.Asset {
	sent := ep.state.PeerCertificates
	certs := append([]*x509.Certificate{}, sent...)
	for _, c := range ep.chain {
		if !contains(sent, c) {
			certs = append(certs, c)
		}
	}
	host, scope := ep.target.addr(), ep.target.key()
	assets := make([]model.Asset, len(certs))
	intermediates := 0
	for i, c := range certs {
		source := SourceServer
		if i >= len(sent) {
			source = SourceTrustStore
		}
		position := ep.position(i, c, source, &intermediates)
		a := x509util.CertificateAsset(c, Name)
		x509util.SetDaysLeft(&a, now)
		a.SetAttr(AttrChainPosition, position)
		a.SetAttr(AttrEndpoint, host)
		a.SetAttr(AttrSource, source)
		x509util.Place(&a, model.Location{Host: host, Detail: position}, scope)
		assets[i] = a
	}
	x509util.LinkChain(assets, certs)
	return assets
}

// position names a certificate's place in the chain: "leaf" for the first
// one sent, "root" for a self-signed certificate or the trust anchor of the
// verified chain, and "intermediate N" (counting from 1 in the order sent)
// for the rest.
func (ep *endpoint) position(i int, c *x509.Certificate, source string, intermediates *int) string {
	if i == 0 {
		return "leaf"
	}
	anchor := source == SourceTrustStore && len(ep.chain) > 0 && c.Equal(ep.chain[len(ep.chain)-1])
	if anchor || bytes.Equal(c.RawSubject, c.RawIssuer) {
		return "root"
	}
	*intermediates++
	return "intermediate " + strconv.Itoa(*intermediates)
}

func contains(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range certs {
		if x.Equal(c) {
			return true
		}
	}
	return false
}

// printable makes a user-supplied string safe to show: bounded, and with
// anything outside printable ASCII replaced.
func printable(s string) string {
	const max = 200
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}
