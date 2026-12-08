package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// The cbom format is a CycloneDX 1.7 cryptographic bill of materials: an
// inventory of what was observed. It contains no findings and no policy
// status; those are in the other formats.
//
// 1.7 (October 2025; 1.7.2 is the current patch release) is used rather
// than 1.6 because it has the fields this inventory needs: a registry of
// algorithm families and elliptic curves, TLS groups and signature schemes
// on a cipher suite, and relatedCryptographicAssets, which replaces the
// signatureAlgorithmRef, subjectPublicKeyRef and algorithmRef fields that
// 1.7 deprecates.
//
// Validated once against the official schema with python-jsonschema 4.26.
// The schema refers to three sibling files, so they are registered by their
// $id:
//
//	base=https://raw.githubusercontent.com/CycloneDX/specification/1.7.2/schema
//	for f in bom-1.7 spdx jsf-0.82 cryptography-defs; do curl -sSLO $base/$f.schema.json; done
//	python3 -m venv venv && ./venv/bin/pip install 'jsonschema[format]' referencing
//	go test ./internal/report -run 'TestGolden/cbom' -update
//	./venv/bin/python internal/report/testdata/validate_cbom.py . internal/report/testdata/sample.cbom.golden
//
// How report assets map to components:
//
//	ssh-client-config, ssh-server-config, ssh-endpoint   protocol, type ssh
//	tls-endpoint, server-config                          protocol, type tls, with version and cipher suites
//	wireguard-peer                                       protocol, type other
//	certificate                                          certificate, plus a public-key component for its subject key
//	ssh-user-key, ssh-host-key, ssh-authorized-key,
//	ssh-known-host, pgp-key                              related-crypto-material, type public-key
//	git-signing and kinds this version does not know     related-crypto-material, type other
//	software                                             application (not a cryptographic asset); it "provides" what it supports
//	hardware-key                                         device (not a cryptographic asset)
//	code-reference                                       no component: an occurrence on the algorithm it names
//
// Every distinct algorithm (scheme, identifier, key size) becomes one
// algorithm component, with an occurrence for each place it was seen and
// only the properties cbomalgo.go can state with certainty. Cipher suites
// and protocol versions are not algorithms; they live on the protocol
// component. An algorithm a peer refused (role "rejected") is not in use,
// so it gets no component and no dependency, only a property on the asset.
//
// Secrets never reach a report, so they cannot reach the CBOM: keys are
// described by algorithm, size and fingerprint.

const (
	cdxSchema      = "http://cyclonedx.org/schema/bom-1.7.schema.json"
	cdxSpecVersion = "1.7"
	cdxCryptoAsset = "cryptographic-asset"
	propPrefix     = "kexdoctor:"
)

// Attribute keys read from assets. They are the names the certificate
// (x509util) and OpenPGP (gpgscan) scanners document.
const (
	attrSubject    = "subject"
	attrIssuer     = "issuer"
	attrSerial     = "serial"
	attrNotBefore  = "not_before"  // RFC 3339
	attrNotAfter   = "not_after"   // RFC 3339
	attrSPKISHA256 = "spki_sha256" // hex SHA-256 of the SubjectPublicKeyInfo
	attrKeyOID     = "key_oid"
	attrSigOID     = "sig_oid"
	attrFinger     = "fingerprint"
	attrCreated    = "created" // RFC 3339
	attrExpires    = "expires" // RFC 3339
	attrName       = "name"
	attrVersion    = "version"
)

type cdxBOM struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
}

type cdxMetadata struct {
	Timestamp  string         `json:"timestamp,omitempty"`
	Lifecycles []cdxLifecycle `json:"lifecycles"`
	Tools      cdxTools       `json:"tools"`
	Properties []cdxProperty  `json:"properties,omitempty"`
}

type cdxLifecycle struct {
	Phase string `json:"phase"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	Crypto     *cdxCrypto    `json:"cryptoProperties,omitempty"`
	Evidence   *cdxEvidence  `json:"evidence,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxCrypto struct {
	AssetType   string          `json:"assetType"`
	Algorithm   *cdxAlgorithm   `json:"algorithmProperties,omitempty"`
	Certificate *cdxCertificate `json:"certificateProperties,omitempty"`
	Material    *cdxMaterial    `json:"relatedCryptoMaterialProperties,omitempty"`
	Protocol    *cdxProtocol    `json:"protocolProperties,omitempty"`
	OID         string          `json:"oid,omitempty"`
}

type cdxAlgorithm struct {
	Primitive    string   `json:"primitive,omitempty"`
	Family       string   `json:"algorithmFamily,omitempty"`
	ParameterSet string   `json:"parameterSetIdentifier,omitempty"`
	Curve        string   `json:"ellipticCurve,omitempty"`
	Mode         string   `json:"mode,omitempty"`
	Functions    []string `json:"cryptoFunctions,omitempty"`
	QuantumLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxCertificate struct {
	SerialNumber   string       `json:"serialNumber,omitempty"`
	SubjectName    string       `json:"subjectName,omitempty"`
	IssuerName     string       `json:"issuerName,omitempty"`
	NotValidBefore string       `json:"notValidBefore,omitempty"`
	NotValidAfter  string       `json:"notValidAfter,omitempty"`
	Format         string       `json:"certificateFormat,omitempty"`
	Related        []cdxRelated `json:"relatedCryptographicAssets,omitempty"`
}

type cdxMaterial struct {
	Type           string       `json:"type"`
	CreationDate   string       `json:"creationDate,omitempty"`
	ExpirationDate string       `json:"expirationDate,omitempty"`
	Size           int          `json:"size,omitempty"`
	Fingerprint    *cdxHash     `json:"fingerprint,omitempty"`
	Related        []cdxRelated `json:"relatedCryptographicAssets,omitempty"`
}

type cdxProtocol struct {
	Type         string           `json:"type"`
	Version      string           `json:"version,omitempty"`
	CipherSuites []cdxCipherSuite `json:"cipherSuites,omitempty"`
	Related      []cdxRelated     `json:"relatedCryptographicAssets,omitempty"`
}

type cdxCipherSuite struct {
	Name             string   `json:"name"`
	Groups           []string `json:"tlsGroups,omitempty"`
	SignatureSchemes []string `json:"tlsSignatureSchemes,omitempty"`
}

type cdxRelated struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

type cdxOccurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	Provides  []string `json:"provides,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func renderCBOM(w *bytes.Buffer, r *model.Report, _ Options) error {
	b := &cbomBuilder{
		refs:  map[string]bool{},
		algos: map[string]*cdxComponent{},
		seen:  map[string]map[cdxOccurrence]bool{},
		deps:  map[string]*cdxDependency{},
	}
	for i := range r.Assets {
		b.addAsset(&r.Assets[i])
	}
	serial, err := cbomSerial(r)
	if err != nil {
		return err
	}
	bom := cdxBOM{
		Schema:       cdxSchema,
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdxSpecVersion,
		SerialNumber: serial,
		Version:      1,
		Metadata:     cbomMetadata(r),
		Components:   b.components(),
		Dependencies: b.dependencies(),
	}
	return writeJSON(w, bom)
}

// cbomSerial derives the serial number from the report, so rendering the
// same report twice gives the same document. CycloneDX suggests a fresh
// random UUID per document; a report already differs from every other
// report by its timestamps, and reproducible output is worth more here.
//
// The value is a version 8 ("custom") UUID in the sense of RFC 9562 section
// 5.8: the first 122 free bits of SHA-256 over a fixed label and the
// report's JSON.
func cbomSerial(r *model.Report) (string, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("hash report: %w", err)
	}
	h := sha256.New()
	h.Write([]byte("kexdoctor cbom serial v1\x00"))
	h.Write(raw)
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x80 // version 8
	u[8] = u[8]&0x3f | 0x80 // RFC 9562 variant
	x := hex.EncodeToString(u)
	return "urn:uuid:" + x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32], nil
}

func cbomMetadata(r *model.Report) cdxMetadata {
	m := cdxMetadata{
		// "operations": an inventory of what is deployed and running.
		Lifecycles: []cdxLifecycle{{Phase: "operations"}},
		Tools: cdxTools{Components: []cdxComponent{{
			Type:    "application",
			Name:    firstNonEmpty(r.Tool.Name, toolName),
			Version: r.Tool.Version,
		}}},
	}
	when := r.Finished
	if when.IsZero() {
		when = r.Started
	}
	if !when.IsZero() {
		m.Timestamp = when.UTC().Format(time.RFC3339)
	}
	m.Properties = properties(
		"report-schema", r.Schema,
		"policy:id", r.Policy.ID,
		"policy:updated", r.Policy.Updated,
		"host:os", r.Host.OS,
		"host:arch", r.Host.Arch,
		"host:hostname", r.Host.Hostname,
	)
	return m
}

// properties builds a property list from name/value pairs under the
// kexdoctor namespace, leaving out empty values.
func properties(pairs ...string) []cdxProperty {
	var out []cdxProperty
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out = append(out, cdxProperty{Name: propPrefix + pairs[i], Value: pairs[i+1]})
		}
	}
	return out
}

// cbomBuilder collects components while assets are added in report order.
type cbomBuilder struct {
	refs   map[string]bool                   // every bom-ref in use
	assets []cdxComponent                    // asset components, in order
	algos  map[string]*cdxComponent          // algorithm components by bom-ref
	seen   map[string]map[cdxOccurrence]bool // occurrences already recorded per algorithm
	deps   map[string]*cdxDependency
}

// uniqueRef returns want, or want with a counter when it is taken: bom-refs
// must be unique within a BOM, and a report loaded from a file may repeat
// an asset ID.
func (b *cbomBuilder) uniqueRef(want string) string {
	ref := firstNonEmpty(want, "asset")
	for n := 2; b.refs[ref]; n++ {
		ref = want + "#" + strconv.Itoa(n)
	}
	b.refs[ref] = true
	return ref
}

func (b *cbomBuilder) components() []cdxComponent {
	out := append([]cdxComponent{}, b.assets...)
	refs := make([]string, 0, len(b.algos))
	for ref := range b.algos {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		out = append(out, *b.algos[ref])
	}
	return out
}

func (b *cbomBuilder) dependencies() []cdxDependency {
	refs := make([]string, 0, len(b.deps))
	for ref := range b.deps {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	out := make([]cdxDependency, 0, len(refs))
	for _, ref := range refs {
		out = append(out, *b.deps[ref])
	}
	return out
}

// link records that from uses (or, for software, provides) to.
func (b *cbomBuilder) link(from, to string, provides bool) {
	d := b.deps[from]
	if d == nil {
		d = &cdxDependency{Ref: from}
		b.deps[from] = d
	}
	list := &d.DependsOn
	if provides {
		list = &d.Provides
	}
	for _, have := range *list {
		if have == to {
			return
		}
	}
	*list = append(*list, to)
}

// isSuite reports whether an algorithm entry is part of a protocol
// description rather than an algorithm of its own.
func isSuite(al model.Algorithm) bool {
	return al.Scheme == model.SchemeTLSCipher || al.Scheme == model.SchemeTLSVersion
}

// addAsset adds the component for one asset together with the algorithm
// components it refers to.
func (b *cbomBuilder) addAsset(a *model.Asset) {
	var used []string // algorithm bom-refs, in observed order, without duplicates
	for _, al := range a.Algorithms {
		if al.Raw == "" || al.Role == model.RoleRejected || isSuite(al) {
			continue
		}
		ref := b.algorithm(al, a)
		if !containsString(used, ref) {
			used = append(used, ref)
		}
	}
	if a.Kind == model.KindCodeReference {
		return
	}

	c := cdxComponent{
		BOMRef:     b.uniqueRef(a.ID),
		Name:       firstNonEmpty(a.Name, firstNonEmpty(a.ID, string(a.Kind))),
		Properties: assetProperties(a),
	}
	if occ, ok := occurrence(a.Location, a.Location.Detail); ok {
		c.Evidence = &cdxEvidence{Occurrences: []cdxOccurrence{occ}}
	}
	related := make([]cdxRelated, 0, len(used))
	for _, ref := range used {
		related = append(related, cdxRelated{Type: "algorithm", Ref: ref})
	}

	provides := false
	switch a.Kind {
	case model.KindSoftware:
		c.Type = "application"
		c.Name = firstNonEmpty(a.Attr(attrName), c.Name)
		c.Version = a.Attr(attrVersion)
		provides = true
	case model.KindHardwareKey:
		c.Type = "device"
	case model.KindCertificate:
		c.Type = cdxCryptoAsset
		c.Crypto = &cdxCrypto{AssetType: "certificate", Certificate: b.certificate(a, c.BOMRef)}
		b.assets = append(b.assets, c)
		return
	case model.KindSSHClientConfig, model.KindSSHServerConfig, model.KindSSHEndpoint:
		c.Type = cdxCryptoAsset
		c.Crypto = &cdxCrypto{AssetType: "protocol", Protocol: &cdxProtocol{Type: "ssh", Related: related}}
	case model.KindTLSEndpoint, model.KindServerConfig:
		c.Type = cdxCryptoAsset
		p := tlsProtocol(a)
		p.Related = related
		c.Crypto = &cdxCrypto{AssetType: "protocol", Protocol: p}
	case model.KindWireGuardPeer:
		c.Type = cdxCryptoAsset
		c.Crypto = &cdxCrypto{AssetType: "protocol", Protocol: &cdxProtocol{Type: "other", Related: related}}
	case model.KindSSHUserKey, model.KindSSHHostKey, model.KindSSHAuthorizedKey, model.KindSSHKnownHost, model.KindPGPKey:
		c.Type = cdxCryptoAsset
		c.Crypto = &cdxCrypto{AssetType: "related-crypto-material", Material: publicKey(a, related)}
	default:
		c.Type = cdxCryptoAsset
		c.Crypto = &cdxCrypto{AssetType: "related-crypto-material", Material: &cdxMaterial{Type: "other", Related: related}}
	}
	for _, ref := range used {
		b.link(c.BOMRef, ref, provides)
	}
	b.assets = append(b.assets, c)
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// assetProperties keeps what CycloneDX has no field for: the kind, the
// usage, each algorithm with its role (configured, offered, negotiated...),
// and the scanner's attributes.
func assetProperties(a *model.Asset) []cdxProperty {
	out := properties("kind", string(a.Kind), "usage", string(a.Usage), "scanner", a.Scanner)
	for _, al := range a.Algorithms {
		if al.Raw == "" {
			continue
		}
		v := al.Raw
		if al.Bits > 0 {
			v += fmt.Sprintf(" (%d bits)", al.Bits)
		}
		out = append(out, properties("algorithm:"+string(al.Role)+":"+string(al.Scheme), v)...)
	}
	keys := make([]string, 0, len(a.Attrs))
	for k := range a.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, properties("attr:"+k, a.Attrs[k])...)
	}
	return out
}

// occurrence turns a location into evidence. Only a path or a host is a
// location in CycloneDX's sense; anything else gives ok == false.
func occurrence(loc model.Location, context string) (cdxOccurrence, bool) {
	where := firstNonEmpty(loc.Path, loc.Host)
	if where == "" {
		return cdxOccurrence{}, false
	}
	occ := cdxOccurrence{Location: where, AdditionalContext: context}
	if loc.Path != "" && loc.Line > 0 {
		occ.Line = loc.Line
	}
	return occ, true
}

// algorithmRef is the bom-ref of an algorithm component. Scheme and key size
// are part of the identity: "RSA" with 2048 and with 4096 bits are different
// entries, and the same word can mean different things in two schemes.
func algorithmRef(al model.Algorithm) string {
	ref := "algorithm:" + string(al.Scheme) + ":" + al.Raw
	if al.Bits > 0 {
		ref += ":" + strconv.Itoa(al.Bits)
	}
	return ref
}

// algorithm returns the bom-ref of the component for al, creating it on
// first use, and records that it was seen on asset a.
func (b *cbomBuilder) algorithm(al model.Algorithm, a *model.Asset) string {
	ref := algorithmRef(al)
	c := b.algos[ref]
	if c == nil {
		b.refs[ref] = true
		name := firstNonEmpty(al.Name, al.Raw)
		if al.Name == "" && al.Bits > 0 && !strings.Contains(al.Raw, strconv.Itoa(al.Bits)) {
			name += "-" + strconv.Itoa(al.Bits)
		}
		c = &cdxComponent{
			Type:       cdxCryptoAsset,
			BOMRef:     ref,
			Name:       name,
			Crypto:     &cdxCrypto{AssetType: "algorithm", Algorithm: algorithmProperties(al)},
			Properties: properties("scheme", string(al.Scheme), "identifier", al.Raw),
		}
		b.algos[ref] = c
		b.seen[ref] = map[cdxOccurrence]bool{}
	}
	if c.Crypto.OID == "" {
		c.Crypto.OID = algorithmOID(al, a)
	}
	context := firstNonEmpty(a.Name, a.ID) + " (" + string(a.Kind) + "), " + string(al.Role)
	if occ, ok := occurrence(a.Location, context); ok && !b.seen[ref][occ] {
		b.seen[ref][occ] = true
		if c.Evidence == nil {
			c.Evidence = &cdxEvidence{}
		}
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, occ)
	}
	return ref
}

// algorithmProperties converts what describeAlgorithm is sure about. It
// returns nil when that is nothing, so the component carries no empty
// object.
func algorithmProperties(al model.Algorithm) *cdxAlgorithm {
	p := describeAlgorithm(al)
	out := &cdxAlgorithm{
		Primitive:    p.primitive,
		Family:       p.family,
		ParameterSet: p.paramSet,
		Curve:        p.curve,
		Mode:         p.mode,
		Functions:    p.functions,
	}
	if p.quantum >= 0 {
		level := p.quantum
		out.QuantumLevel = &level
	}
	if out.Primitive == "" && out.Family == "" && out.ParameterSet == "" && out.Curve == "" && out.QuantumLevel == nil {
		return nil
	}
	return out
}

var reOID = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*)){1,40}$`)

// algorithmOID returns the object identifier a certificate asset records for
// its key or signature algorithm.
func algorithmOID(al model.Algorithm, a *model.Asset) string {
	if a.Kind != model.KindCertificate {
		return ""
	}
	oid := ""
	switch {
	case al.Scheme == model.SchemeX509Key && al.Role == model.RoleKey:
		oid = a.Attr(attrKeyOID)
	case al.Scheme == model.SchemeX509Sig && al.Role == model.RoleSignature:
		oid = a.Attr(attrSigOID)
	}
	if !reOID.MatchString(oid) {
		return ""
	}
	return oid
}

// certificate builds the certificate properties and, when the asset names
// its subject key algorithm, a public-key component for that key. The
// certificate depends on its signature algorithm and its key; the key
// depends on its algorithm.
func (b *cbomBuilder) certificate(a *model.Asset, ref string) *cdxCertificate {
	cert := &cdxCertificate{
		SerialNumber:   a.Attr(attrSerial),
		SubjectName:    a.Attr(attrSubject),
		IssuerName:     a.Attr(attrIssuer),
		NotValidBefore: dateTime(a.Attr(attrNotBefore)),
		NotValidAfter:  dateTime(a.Attr(attrNotAfter)),
		Format:         "X.509",
	}
	for _, al := range a.Algorithms {
		if al.Raw == "" || al.Role == model.RoleRejected || isSuite(al) {
			continue
		}
		algo := algorithmRef(al)
		if al.Role != model.RoleKey {
			cert.Related = append(cert.Related, cdxRelated{Type: "algorithm", Ref: algo})
			b.link(ref, algo, false)
			continue
		}
		key := cdxComponent{
			Type:   cdxCryptoAsset,
			BOMRef: b.uniqueRef(ref + "/public-key"),
			Name:   "Public key of " + firstNonEmpty(a.Name, a.ID),
			Crypto: &cdxCrypto{AssetType: "related-crypto-material", Material: &cdxMaterial{
				Type:        "public-key",
				Size:        al.Bits,
				Fingerprint: sha256Hex(a.Attr(attrSPKISHA256)),
				Related:     []cdxRelated{{Type: "algorithm", Ref: algo}},
			}},
		}
		b.assets = append(b.assets, key)
		cert.Related = append(cert.Related, cdxRelated{Type: "publicKey", Ref: key.BOMRef})
		b.link(ref, key.BOMRef, false)
		b.link(key.BOMRef, algo, false)
	}
	return cert
}

// publicKey describes key material that the report knows by its public
// part. Size is set only when the scanner recorded one.
func publicKey(a *model.Asset, related []cdxRelated) *cdxMaterial {
	m := &cdxMaterial{
		Type:           "public-key",
		CreationDate:   dateTime(a.Attr(attrCreated)),
		ExpirationDate: dateTime(a.Attr(attrExpires)),
		Fingerprint:    keyFingerprint(a),
		Related:        related,
	}
	for _, al := range a.Algos(model.Scheme(""), model.RoleKey) {
		_ = al
	}
	for _, al := range a.Algorithms {
		if al.Role == model.RoleKey && al.Bits > 0 {
			m.Size = al.Bits
			break
		}
	}
	return m
}

// dateTime returns an RFC 3339 timestamp in UTC, or "" when s is not one.
func dateTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

var (
	reHex64    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reHex40    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	reSSHPrint = regexp.MustCompile(`^SHA256:([A-Za-z0-9+/]{43})=?$`)
)

// sha256Hex wraps a hex SHA-256 digest, or returns nil when v is not one
// (for example because redaction shortened it).
func sha256Hex(v string) *cdxHash {
	if !reHex64.MatchString(v) {
		return nil
	}
	return &cdxHash{Alg: "SHA-256", Content: strings.ToLower(v)}
}

// keyFingerprint converts a key fingerprint when its hash algorithm is
// certain: OpenSSH's "SHA256:<base64>" form says so itself, and an OpenPGP
// fingerprint is SHA-1 for version 4 keys (40 hex digits) and SHA-256 for
// version 6 keys (64 hex digits), RFC 9580 section 5.5.4.
func keyFingerprint(a *model.Asset) *cdxHash {
	v := a.Attr(attrFinger)
	if m := reSSHPrint.FindStringSubmatch(v); m != nil {
		raw, err := base64.RawStdEncoding.DecodeString(m[1])
		if err != nil || len(raw) != sha256.Size {
			return nil
		}
		return &cdxHash{Alg: "SHA-256", Content: hex.EncodeToString(raw)}
	}
	if a.Kind != model.KindPGPKey {
		return nil
	}
	switch {
	case reHex40.MatchString(v):
		return &cdxHash{Alg: "SHA-1", Content: strings.ToLower(v)}
	case reHex64.MatchString(v):
		return &cdxHash{Alg: "SHA-256", Content: strings.ToLower(v)}
	}
	return nil
}

// tlsProtocol describes a TLS endpoint or server configuration: the
// protocol version when it is unambiguous, and one entry per cipher suite.
func tlsProtocol(a *model.Asset) *cdxProtocol {
	p := &cdxProtocol{Type: "tls", Version: tlsVersion(a)}
	groups := distinctRaw(a, model.SchemeTLSGroup)
	sigs := distinctRaw(a, model.SchemeTLSSig)
	for _, name := range distinctRaw(a, model.SchemeTLSCipher) {
		suite := cdxCipherSuite{Name: name}
		if suiteNegotiatesGroup(name) {
			suite.Groups, suite.SignatureSchemes = groups, sigs
		}
		p.CipherSuites = append(p.CipherSuites, suite)
	}
	return p
}

// suiteNegotiatesGroup reports whether a cipher suite leaves the key
// exchange group and the signature scheme to separate negotiation, so that
// the asset's groups and schemes apply to it: every TLS 1.3 suite (RFC 8446
// section 4.1.1; their names have no "_WITH_") and the ephemeral
// Diffie-Hellman suites of TLS 1.2 (RFC 8422, RFC 7919). Static RSA, PSK
// and anonymous suites are left without.
func suiteNegotiatesGroup(name string) bool {
	u := strings.ToUpper(name)
	if strings.HasPrefix(u, "TLS_") && !strings.Contains(u, "_WITH_") {
		return true
	}
	return strings.Contains(u, "ECDHE") || strings.Contains(u, "DHE")
}

// tlsVersion returns the protocol version: the negotiated one, or the only
// one observed. Several candidates give "", because the field holds one.
func tlsVersion(a *model.Asset) string {
	var all, negotiated []string
	for _, al := range a.Algorithms {
		if al.Scheme != model.SchemeTLSVersion || al.Raw == "" || al.Role == model.RoleRejected {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(al.Raw, "TLSv"), "TLS"))
		if !containsString(all, v) {
			all = append(all, v)
		}
		if al.Role == model.RoleNegotiated && !containsString(negotiated, v) {
			negotiated = append(negotiated, v)
		}
	}
	switch {
	case len(negotiated) == 1:
		return negotiated[0]
	case len(all) == 1:
		return all[0]
	}
	return ""
}

// distinctRaw lists the identifiers of one scheme in observed order, leaving
// out what a peer rejected.
func distinctRaw(a *model.Asset, scheme model.Scheme) []string {
	var out []string
	for _, al := range a.Algorithms {
		if al.Scheme == scheme && al.Raw != "" && al.Role != model.RoleRejected && !containsString(out, al.Raw) {
			out = append(out, al.Raw)
		}
	}
	return out
}
