package gpgscan

import (
	"strconv"
	"strings"
	"time"

	"github.com/denys-zarubin/kexdoctor/internal/model"
)

// Attribute keys of the pgp-key assets. doc.go describes each one.
const (
	attrFingerprint        = "fingerprint"
	attrKeyID              = "keyid"
	attrRole               = "role"
	attrPrimaryFingerprint = "primary_fingerprint"
	attrPrimaryKeyID       = "primary_keyid"
	attrSecret             = "secret"
	attrCardSerial         = "card_serial"
	attrCapabilities       = "capabilities"
	attrCreated            = "created"
	attrExpires            = "expires"
	attrValidity           = "validity"
	attrAlgoID             = "algo_id"
	attrBits               = "bits"
	attrCurve              = "curve"
	attrCompliance         = "compliance"
	attrKeygrip            = "keygrip"
	attrUID                = "uid"
)

// Values of the "validity" attribute.
const (
	validityOK       = "ok"
	validityRevoked  = "revoked"
	validityExpired  = "expired"
	validityDisabled = "disabled"
	validityInvalid  = "invalid"
)

// Values of the "secret" attribute.
const (
	secretHeld = "true"
	secretStub = "stub"
)

// secretState is what a secret key listing says about one key.
type secretState struct {
	// value is secretHeld or secretStub.
	value string
	// cardSerial is the serial number of the smartcard or token that holds
	// the key, when the listing gave one.
	cardSerial string
	// keygrip is the name gpg-agent knows the key by. Secret listings
	// print it, public ones do not.
	keygrip string
}

// secretStateOf reads field 15 of a sec or ssb record (DETAILS, "S/N of a
// token"): a serial number when the key lives on a card, "#" when only a
// stub is present, and "+" or nothing when gpg has the secret key.
func secretStateOf(k *key) secretState {
	st := secretState{value: secretStub, keygrip: k.keygrip}
	switch k.token {
	case "", "+":
		st.value = secretHeld
	case "#":
	default:
		st.cardSerial = k.token
	}
	return st
}

// keyRef identifies a key for lookups: by fingerprint when gpg printed one,
// else by its 64-bit key id. GnuPG 1.4 and 2.0 need --with-fingerprint twice
// to print subkey fingerprints, and a listing from a different front end may
// lack them altogether.
func keyRef(k *key) string {
	if k.fingerprint != "" {
		return k.fingerprint
	}
	return "keyid:" + k.keyID
}

// validityOf turns field 2 and the capability field into the "validity"
// attribute. The order is the one GnuPG applies in g10/keylist.c: invalid,
// revoked, expired, and only then the trust letter, which is "d" for a
// disabled key in old versions; current ones add "D" to the capabilities
// instead. A key whose expiration time has passed is reported as expired
// even when gpg did not flag it, which GnuPG before 2.1 never does in
// secret key listings.
func validityOf(k *key, now time.Time) string {
	switch k.validity {
	case 'i':
		return validityInvalid
	case 'r':
		return validityRevoked
	case 'e':
		return validityExpired
	case 'd':
		return validityDisabled
	}
	if strings.IndexByte(k.caps, 'D') >= 0 {
		return validityDisabled
	}
	if !k.expires.IsZero() && !now.IsZero() && k.expires.Before(now) {
		return validityExpired
	}
	return validityOK
}

// keyContext is what a key asset needs to know beyond its own record.
type keyContext struct {
	home    string       // display form of the GnuPG home
	now     time.Time    // scan time, for expiry
	blk     *block       //
	own     bool         // the block is one of the user's own
	secret  *secretState // state of this key, nil when not the user's
	primary string       // validity of the primary key, for subkeys
}

// keyAsset builds the asset for one primary key or subkey.
func keyAsset(k *key, c keyContext) model.Asset {
	raw, bits := keyAlgorithm(k.algoID, k.curve, k.bits)
	label, role := "key", "primary"
	if !k.primary {
		label, role = "subkey", "subkey"
	}
	a := model.Asset{
		ID:    keyAssetID(k, &c.blk.primary),
		Kind:  model.KindPGPKey,
		Name:  "OpenPGP " + label + " " + k.keyID,
		Usage: usageOf(k.caps, k.algoID),
		Location: model.Location{
			Path:   c.home,
			Detail: label + " " + shortKeyID(k.keyID),
		},
		Algorithms: []model.Algorithm{{
			Raw:    raw,
			Scheme: model.SchemePGPKey,
			Role:   model.RoleKey,
			Bits:   bits,
		}},
		Scanner: scannerName,
	}
	a.SetAttr(attrFingerprint, k.fingerprint)
	a.SetAttr(attrKeyID, k.keyID)
	a.SetAttr(attrRole, role)
	if !k.primary {
		a.SetAttr(attrPrimaryFingerprint, c.blk.primary.fingerprint)
		a.SetAttr(attrPrimaryKeyID, c.blk.primary.keyID)
	}
	a.SetAttr(attrAlgoID, strconv.Itoa(k.algoID))
	if k.bits > 0 {
		a.SetAttr(attrBits, strconv.Itoa(k.bits))
	}
	a.SetAttr(attrCurve, k.curve)
	a.SetAttr(attrCapabilities, k.caps)
	a.SetAttr(attrCompliance, k.compliance)
	a.SetAttr(attrValidity, effectiveValidity(k, c))
	if !k.created.IsZero() {
		a.SetAttr(attrCreated, k.created.Format(time.RFC3339))
	}
	a.SetAttr(attrExpires, expiresAttr(k))
	if c.own {
		// The user's own identity. User ids of other people's keys never
		// get this far: the parser drops them.
		a.SetAttr(attrUID, c.blk.uid)
	}
	keygrip := k.keygrip
	if c.secret != nil {
		a.SetAttr(attrSecret, c.secret.value)
		a.SetAttr(attrCardSerial, c.secret.cardSerial)
		if keygrip == "" {
			keygrip = c.secret.keygrip
		}
	}
	a.SetAttr(attrKeygrip, keygrip)
	return a
}

// keyAssetID derives the stable asset id. A primary key is identified by its
// fingerprint. A subkey is identified together with its primary key, because
// the same subkey can be bound to more than one primary key.
func keyAssetID(k, primary *key) string {
	if k.primary {
		return model.NewAssetID(model.KindPGPKey, keyRef(k))
	}
	return model.NewAssetID(model.KindPGPKey, keyRef(primary), keyRef(k))
}

// effectiveValidity is the key's own validity, or for a subkey that is fine
// by itself, the validity of its primary key: a subkey of a revoked, expired
// or disabled key cannot be used either. GnuPG marks such subkeys itself for
// revocation and expiry but not for a disabled primary key.
func effectiveValidity(k *key, c keyContext) string {
	own := validityOf(k, c.now)
	if own == validityOK && !k.primary && c.primary != "" {
		return c.primary
	}
	return own
}

// expiresAttr renders field 7: an RFC 3339 time, "never" when the field is
// empty, and nothing when gpg printed something that is not a date.
func expiresAttr(k *key) string {
	switch {
	case k.expiresBad:
		return ""
	case k.expires.IsZero():
		return "never"
	}
	return k.expires.Format(time.RFC3339)
}

// shortKeyID returns the last eight digits of a key id, the "short key id"
// that GnuPG shows with --keyid-format short.
func shortKeyID(keyID string) string {
	if len(keyID) <= 8 {
		return keyID
	}
	return keyID[len(keyID)-8:]
}

// softwareAsset describes the GnuPG program itself.
func softwareAsset(v versionInfo, path, home string) model.Asset {
	a := model.Asset{
		// The system scanner may report the same executable. The scanner
		// name is part of the id so the two assets do not collide.
		ID:         model.NewAssetID(model.KindSoftware, scannerName, softwareName, path),
		Kind:       model.KindSoftware,
		Name:       softwareName,
		Usage:      model.UsageNone,
		Location:   model.Location{Path: path},
		Algorithms: supportedAlgorithms(v.pubkey),
		Scanner:    scannerName,
	}
	a.SetAttr("name", softwareName)
	a.SetAttr("version", v.version)
	if major, minor, ok := majorMinor(v.version); ok {
		a.SetAttr("version_major", strconv.Itoa(major))
		a.SetAttr("version_minor", strconv.Itoa(minor))
	}
	a.SetAttr("raw", v.banner)
	a.SetAttr("path", path)
	a.SetAttr("libgcrypt", v.libgcrypt)
	a.SetAttr("home", home)
	a.SetAttr("pubkey", strings.Join(v.pubkey, ", "))
	return a
}
