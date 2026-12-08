package x509util

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// MaxCertificates bounds how many certificates Decode returns from one
// input. A system CA bundle holds a few hundred; anything far beyond that is
// not a file this tool is meant to describe.
const MaxCertificates = 2000

// ErrNoCertificate is returned when the input holds no certificate at all.
var ErrNoCertificate = errors.New("no certificate found")

// ErrTooManyCertificates is returned, together with the first
// MaxCertificates entries, when the input holds more than that.
var ErrTooManyCertificates = errors.New("too many certificates in one input")

// Entry is one certificate found by Decode.
type Entry struct {
	// DER is the certificate as found, whether or not it could be parsed.
	DER []byte
	// Cert is nil when crypto/x509 refused the certificate.
	Cert *x509.Certificate
	// Err says why Cert is nil.
	Err error
}

// Decode finds every certificate in data, which is either PEM text (any
// number of blocks, in any order, mixed with other text) or DER (one
// certificate or several concatenated).
//
// In PEM input only CERTIFICATE, X509 CERTIFICATE and TRUSTED CERTIFICATE
// blocks are decoded. Every other block is skipped by its BEGIN and END
// lines without base64-decoding its body, so a private key that shares a
// file with its certificate is never decoded, let alone parsed.
//
// A certificate that crypto/x509 refuses (an unsupported curve, a malformed
// extension) still yields an Entry, with Err set, so the caller can report
// it; see UnparsedAsset.
func Decode(data []byte) ([]Entry, error) {
	var der []Entry
	var derErr error
	// DER starts with the SEQUENCE tag, 0x30. That is also the character
	// "0", so text may start with it too: a DER reading is only final when
	// it produced a certificate.
	if len(data) > 0 && data[0] == 0x30 {
		der, derErr = decodeDER(data)
		for _, e := range der {
			if e.Cert != nil {
				return der, derErr
			}
		}
	}
	if entries, err := decodePEM(data); len(entries) > 0 {
		return entries, err
	}
	if len(der) == 0 {
		return nil, ErrNoCertificate
	}
	return der, derErr
}

// ParseCertificates returns the certificates in a PEM bundle or DER input.
//
// It returns every certificate that parsed. The error is non-nil when the
// input holds no certificate, and also when some certificates were found but
// refused by crypto/x509; in that case the slice is still useful and the
// error (an errors.Join) names each refused certificate by position.
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	entries, err := Decode(data)
	errs := []error{err}
	var certs []*x509.Certificate
	for i, e := range entries {
		if e.Cert != nil {
			certs = append(certs, e.Cert)
			continue
		}
		errs = append(errs, fmt.Errorf("certificate %d: %w", i+1, e.Err))
	}
	return certs, errors.Join(errs...)
}

// PrivateKeyPEMKinds returns the labels of the PEM blocks in data that hold
// private keys, such as "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE
// KEY", "EC PRIVATE KEY" or "OPENSSH PRIVATE KEY", each once, in order of
// first appearance.
//
// It reads BEGIN lines only. The key material is never decoded or parsed.
func PrivateKeyPEMKinds(data []byte) []string {
	const maxKinds = 16
	var kinds []string
	forEachLine(data, func(line []byte) bool {
		label, ok := pemBoundary(line, pemBegin)
		if !ok || !strings.Contains(label, "PRIVATE KEY") {
			return true
		}
		for _, k := range kinds {
			if k == label {
				return true
			}
		}
		kinds = append(kinds, label)
		return len(kinds) < maxKinds
	})
	return kinds
}

// ContainsCertificatePEM reports whether data has a BEGIN line for one of the
// certificate labels Decode understands. It is a cheap test for deciding
// whether a file of unknown type is worth decoding.
func ContainsCertificatePEM(data []byte) bool {
	found := false
	forEachLine(data, func(line []byte) bool {
		if label, ok := pemBoundary(line, pemBegin); ok && isCertificateLabel(label) {
			found = true
		}
		return !found
	})
	return found
}

func decodeDER(data []byte) ([]Entry, error) {
	var entries []Entry
	for len(data) > 0 {
		der, rest, ok := firstElement(data)
		if !ok {
			// Trailing bytes that are not DER. If nothing was framed before
			// them the input is not DER at all and the caller tries PEM.
			break
		}
		if len(entries) == MaxCertificates {
			return entries, ErrTooManyCertificates
		}
		entries = append(entries, parseEntry(der))
		data = rest
	}
	return entries, nil
}

func decodePEM(data []byte) ([]Entry, error) {
	var entries []Entry
	var err error
	forEachPEMBlock(data, func(label string, block []byte) bool {
		if !isCertificateLabel(label) {
			return true
		}
		if len(entries) == MaxCertificates {
			err = ErrTooManyCertificates
			return false
		}
		entries = append(entries, decodePEMCertificate(label, block))
		return true
	})
	return entries, err
}

// decodePEMCertificate decodes one certificate block. block spans the BEGIN
// line through the END line.
func decodePEMCertificate(label string, block []byte) Entry {
	// encoding/pem wants the BEGIN line to start at column zero.
	b, _ := pem.Decode(bytes.TrimLeft(block, " \t"))
	if b == nil {
		return Entry{Err: errors.New("malformed PEM block")}
	}
	der := b.Bytes
	if label == labelTrustedCertificate {
		// OpenSSL's "TRUSTED CERTIFICATE" is a certificate followed by an
		// X509_AUX structure of trust settings (x509(1), "TRUST SETTINGS").
		// Only the first element is the certificate.
		first, _, ok := firstElement(der)
		if !ok {
			return Entry{DER: der, Err: errors.New("malformed trusted certificate")}
		}
		der = first
	}
	return parseEntry(der)
}

func parseEntry(der []byte) Entry {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Entry{DER: der, Err: fmt.Errorf("parse certificate: %w", err)}
	}
	return Entry{DER: der, Cert: cert}
}

// firstElement splits the first complete DER element off data. It reports
// false when data does not start with a well-formed SEQUENCE.
func firstElement(data []byte) (element, rest []byte, ok bool) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(data, &raw)
	if err != nil || raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return nil, nil, false
	}
	return raw.FullBytes, rest, true
}

// PEM labels that hold a certificate. RFC 7468, Section 5.1 defines
// "CERTIFICATE" and notes "X509 CERTIFICATE" as a legacy alias.
const (
	labelCertificate        = "CERTIFICATE"
	labelX509Certificate    = "X509 CERTIFICATE"
	labelTrustedCertificate = "TRUSTED CERTIFICATE"
)

func isCertificateLabel(label string) bool {
	return label == labelCertificate || label == labelX509Certificate || label == labelTrustedCertificate
}

const (
	pemBegin = "-----BEGIN "
	pemEnd   = "-----END "
	pemTail  = "-----"
	// maxPEMLabel bounds a label. The longest label in common use is
	// "ENCRYPTED PRIVATE KEY"; RFC 7468 sets no limit.
	maxPEMLabel = 64
)

// pemBoundary reports whether line is an encapsulation boundary of the given
// kind (pemBegin or pemEnd) and returns its label. RFC 7468, Section 3
// allows whitespace around a boundary line, so it is trimmed first.
func pemBoundary(line []byte, kind string) (string, bool) {
	line = bytes.TrimSpace(line)
	if !bytes.HasPrefix(line, []byte(kind)) || !bytes.HasSuffix(line, []byte(pemTail)) {
		return "", false
	}
	if len(line) < len(kind)+len(pemTail) {
		return "", false
	}
	label := line[len(kind) : len(line)-len(pemTail)]
	if len(label) == 0 || len(label) > maxPEMLabel {
		return "", false
	}
	for _, c := range label {
		// RFC 7468, Section 3: label characters are printable ASCII.
		if c < 0x20 || c > 0x7e {
			return "", false
		}
	}
	return string(label), true
}

// forEachLine calls fn with each line of data, without its line ending,
// until fn returns false.
func forEachLine(data []byte, fn func(line []byte) bool) {
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		if !fn(line) {
			return
		}
	}
}

// forEachPEMBlock calls fn with the label and full text of each complete PEM
// block in data until fn returns false. A BEGIN line with no matching END
// line is skipped, as is any text between blocks.
func forEachPEMBlock(data []byte, fn func(label string, block []byte) bool) {
	label, start, open := "", 0, false
	offset := 0
	forEachLine(data, func(line []byte) bool {
		lineStart := offset
		// The next line starts after the newline that forEachLine removed,
		// except at the end of input where there may be none.
		offset = min(lineStart+len(line)+1, len(data))
		if l, ok := pemBoundary(line, pemBegin); ok {
			// A new BEGIN abandons an unterminated block.
			label, start, open = l, lineStart, true
			return true
		}
		if !open {
			return true
		}
		if l, ok := pemBoundary(line, pemEnd); ok && l == label {
			open = false
			return fn(label, data[start:offset])
		}
		return true
	})
}
