package sshprobe

import (
	"slices"
	"strconv"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/sshwire"
)

// Values of the "source" and "skipped" attributes.
const (
	sourceTarget = "target"
	sourceConfig = "config"
	skippedProxy = "proxy"
)

const (
	// maxListed is how many names of one algorithm list are kept. OpenSSH
	// offers about a dozen of each kind; a list ten times that long is not
	// a list anyone negotiates from, and a peer may send thousands.
	maxListed = 128
	// maxBannerLen is the length RFC 4253 section 4.2 allows for an
	// identification string. sshwire reads longer ones.
	maxBannerLen = 255
)

// newAsset makes the asset for an endpoint with the facts that do not
// depend on a connection.
func newAsset(e *endpoint) model.Asset {
	address := e.address()
	a := model.Asset{
		ID:       model.NewAssetID(model.KindSSHEndpoint, address),
		Kind:     model.KindSSHEndpoint,
		Name:     "ssh " + address,
		Usage:    model.UsageKeyExchange,
		Location: model.Location{Host: address},
		Scanner:  scannerName,
	}
	a.SetAttr("host", e.host)
	a.SetAttr("port", e.port)
	a.SetAttr("source", e.source())
	a.SetAttr("aliases", strings.Join(e.aliases, ","))
	a.SetAttr("proxy_aliases", strings.Join(e.proxied, ","))
	return a
}

// skippedAsset is the asset for an endpoint that is only reached through a
// proxy and was therefore not contacted.
func skippedAsset(e *endpoint) model.Asset {
	a := newAsset(e)
	a.SetAttr("skipped", skippedProxy)
	return a
}

// probedAsset is the asset for an endpoint that was contacted, whatever
// came of it.
func probedAsset(e *endpoint, seen observation) model.Asset {
	a := newAsset(e)
	a.SetAttr("ip", seen.ip)
	if seen.hello != nil {
		setIdentification(&a, seen.hello)
	}
	if seen.class != "" {
		a.SetAttr("error", seen.class)
		a.SetAttr("error_detail", seen.detail)
		return a
	}
	setOffer(&a, seen.hello)
	return a
}

// setIdentification records what the identification string says. sshwire
// guarantees it is printable ASCII.
func setIdentification(a *model.Asset, h *sshwire.ServerHello) {
	sw := sshwire.ParseSoftware(h.Banner)
	a.SetAttr("banner", clip(h.Banner, maxBannerLen))
	a.SetAttr("protocol", clip(h.ProtoVersion, maxBannerLen))
	a.SetAttr("software", clip(sw.Product, maxBannerLen))
	a.SetAttr("version", clip(sw.Version, maxBannerLen))
	a.SetAttr("software_comment", clip(sw.Comment, maxBannerLen))
	if major, minor, ok := versionNumbers(sw.Version); ok {
		a.SetAttr("version_major", major)
		a.SetAttr("version_minor", minor)
	}
}

// versionNumbers returns the first and, when there is one, the second
// number of a version such as "9.6p1" as decimal strings. ok is false when
// the version does not start with a number.
func versionNumbers(version string) (major, minor string, ok bool) {
	major = leadingDigits(version)
	if major == "" {
		return "", "", false
	}
	if rest, found := strings.CutPrefix(version[len(major):], "."); found {
		minor = leadingDigits(rest)
	}
	return major, minor, true
}

// leadingDigits returns the decimal digits s starts with. More than nine
// is not a version number.
func leadingDigits(s string) string {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n > 9 {
		return ""
	}
	return s[:n]
}

// setOffer records the algorithm lists of the server's KEXINIT. The names
// are valid RFC 4251 names (sshwire checks), so they are stored as sent.
func setOffer(a *model.Asset, h *sshwire.ServerHello) {
	kex, cutKex := limit(withoutMarkers(h.Kex))
	ciphers, cutCiphers := limit(h.CiphersS2C)
	macs, cutMACs := limit(h.MACsS2C)
	hostKeys, cutHostKeys := limit(h.HostKeyAlgorithms)

	a.Algorithms = appendOffered(a.Algorithms, model.SchemeSSHKex, kex)
	a.Algorithms = appendOffered(a.Algorithms, model.SchemeSSHCipher, ciphers)
	a.Algorithms = appendOffered(a.Algorithms, model.SchemeSSHMAC, macs)

	a.SetAttr("host_key_algorithms", strings.Join(hostKeys, ","))
	a.SetAttr("strict_kex", strconv.FormatBool(h.StrictKex))
	a.SetAttr("ext_info", strconv.FormatBool(h.ExtInfo))
	// Every server looked at so far sends the same list for both
	// directions. One that does not gets the other direction spelled out.
	if !slices.Equal(h.CiphersC2S, h.CiphersS2C) {
		list, cut := limit(h.CiphersC2S)
		cutCiphers = cutCiphers || cut
		a.SetAttr("ciphers_client_to_server", strings.Join(list, ","))
	}
	if !slices.Equal(h.MACsC2S, h.MACsS2C) {
		list, cut := limit(h.MACsC2S)
		cutMACs = cutMACs || cut
		a.SetAttr("macs_client_to_server", strings.Join(list, ","))
	}
	if cutKex || cutCiphers || cutMACs || cutHostKeys {
		a.SetAttr("truncated", "true")
	}
}

// withoutMarkers drops the entries of a kex list that are not key exchange
// methods. sshwire already lifts them out into StrictKex and ExtInfo; this
// keeps the promise of this package's own documentation independent of it.
func withoutMarkers(names []string) []string {
	if !slices.ContainsFunc(names, isKexMarker) {
		return names
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if !isKexMarker(name) {
			out = append(out, name)
		}
	}
	return out
}

// limit caps a list at maxListed names.
func limit(names []string) (kept []string, cut bool) {
	if len(names) > maxListed {
		return names[:maxListed], true
	}
	return names, false
}

// appendOffered adds one list, in the server's order, with RoleOffered.
func appendOffered(dst []model.Algorithm, scheme model.Scheme, names []string) []model.Algorithm {
	for _, name := range names {
		dst = append(dst, model.Algorithm{Raw: name, Scheme: scheme, Role: model.RoleOffered})
	}
	return dst
}
