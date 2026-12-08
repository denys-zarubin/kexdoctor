package certscan

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/scan"
	"github.com/denys-zarubin/kexdoctor/internal/x509util"
)

// Attribute keys this scanner adds to certificate assets. doc.go says what
// each one means.
const (
	AttrFile        = "file"
	AttrFormat      = "format"
	AttrBundleIndex = "bundle_index"
	AttrBundleSize  = "bundle_size"
	AttrOrigin      = "origin"
	AttrKeyInFile   = "private_key_in_file"
)

// Values of the format attribute.
const (
	FormatPEM = "pem"
	FormatDER = "der"
)

// reader turns candidate files into assets.
type reader struct {
	env   *scan.Env
	stats *stats
}

// assets reads one file and describes every certificate in it. A file that
// holds no certificate yields nothing and is not an error: most .pem files
// next to a certificate are keys, requests or parameters.
func (r *reader) assets(c candidate) []model.Asset {
	shown := r.env.Display(c.path)
	data, err := r.env.ReadFile(c.path, maxFileSize)
	if err != nil {
		r.stats.unreadable++
		r.env.Logf("certs: %s: %s", shown, reason(err))
		return nil
	}
	isPEM := x509util.ContainsCertificatePEM(data)
	if c.sniff && !isPEM {
		return nil
	}
	format := FormatDER
	var keyKinds []string
	if isPEM {
		format = FormatPEM
		// Labels of BEGIN lines only; the key itself is not decoded.
		keyKinds = x509util.PrivateKeyPEMKinds(data)
	}
	entries, err := x509util.Decode(data)
	if isPEM {
		// The decoded certificates are copies. The file's text, which may
		// include a private key, is not needed any longer and is wiped
		// instead of being left for the garbage collector.
		clear(data)
	}
	if errors.Is(err, x509util.ErrTooManyCertificates) {
		r.stats.truncated++
		r.env.Logf("certs: %s: more than %d certificates, the rest are not reported", shown, x509util.MaxCertificates)
	}

	var assets []model.Asset
	var certs []*x509.Certificate
	for i, e := range entries {
		a, ok := r.describe(e)
		if !ok {
			// DER is only a guess from the first byte, so a file that does
			// not decode was something else. A PEM block labelled
			// CERTIFICATE that does not decode is worth mentioning.
			if isPEM {
				r.stats.undecodable++
				r.env.Logf("certs: %s: certificate %d could not be decoded", shown, i+1)
			}
			continue
		}
		x509util.SetDaysLeft(&a, r.env.Now)
		a.SetAttr(AttrFile, shown)
		a.SetAttr(AttrFormat, format)
		a.SetAttr(AttrBundleIndex, strconv.Itoa(i+1))
		a.SetAttr(AttrBundleSize, strconv.Itoa(len(entries)))
		a.SetAttr(AttrOrigin, c.origin)
		a.SetAttr(AttrKeyInFile, strings.Join(keyKinds, ","))
		loc := model.Location{Path: shown, Detail: detail(i+1, len(entries))}
		x509util.Place(&a, loc, strconv.Itoa(i+1))
		assets = append(assets, a)
		certs = append(certs, e.Cert)
	}
	x509util.LinkChain(assets, certs)
	return assets
}

// describe builds the asset for one certificate, falling back to the outer
// structure when crypto/x509 refused it.
func (r *reader) describe(e x509util.Entry) (model.Asset, bool) {
	if e.Cert != nil {
		return x509util.CertificateAsset(e.Cert, Name), true
	}
	if len(e.DER) == 0 {
		return model.Asset{}, false
	}
	a, err := x509util.UnparsedAsset(e.DER, Name, e.Err)
	return a, err == nil
}

// detail says where in a bundle a certificate is. A file with a single
// certificate needs no detail.
func detail(index, total int) string {
	if total <= 1 {
		return ""
	}
	return fmt.Sprintf("certificate %d of %d", index, total)
}
