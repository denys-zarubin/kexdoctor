package gpgscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// listings are the saved outputs of real gpg runs, see testdata/generate.sh.
var listings = []string{
	"gnupg-1.4.public.colons",
	"gnupg-1.4.secret.colons",
	"gnupg-2.2.public.colons",
	"gnupg-2.2.secret.colons",
	"gnupg-2.2.public-verbose.colons",
	"gnupg-2.4.public.colons",
	"gnupg-2.4.secret.colons",
	"gnupg-2.4.public-verbose.colons",
	"gnupg-2.5.public.colons",
	"gnupg-2.5.secret.colons",
	"gnupg-2.5.public-verbose.colons",
	"gnupg-2.5-allow9980.public.colons",
	"gnupg-2.5-allow9980.secret.colons",
	"gnupg-2.5-no9980.public.colons",
	"handmade-card.public.colons",
	"handmade-card.secret.colons",
	"handmade-future.public.colons",
}

// TestParseListingFixtures checks what must hold for every listing a real
// gpg printed: each key record becomes a key, each key has its fingerprint,
// and nothing is reported as unreadable.
func TestParseListingFixtures(t *testing.T) {
	for _, name := range listings {
		t.Run(name, func(t *testing.T) {
			data := fixture(t, name)
			blocks, stats := parseAll(t, data, keepAll)

			wantPrimaries := countRecords(data, "pub", "sec")
			wantSubkeys := countRecords(data, "sub", "ssb")
			if wantPrimaries == 0 {
				t.Fatal("fixture has no keys")
			}
			gotSubkeys := 0
			for _, b := range blocks {
				gotSubkeys += len(b.subkeys)
			}
			if len(blocks) != wantPrimaries || gotSubkeys != wantSubkeys {
				t.Errorf("parsed %d primary keys and %d subkeys, listing has %d and %d",
					len(blocks), gotSubkeys, wantPrimaries, wantSubkeys)
			}
			if stats.blocks != len(blocks) || stats.malformed != 0 || stats.longLines != 0 {
				t.Errorf("stats = %+v, want %d blocks and nothing skipped", stats, len(blocks))
			}

			secretListing := strings.Contains(name, ".secret.")
			for _, b := range blocks {
				if !b.primary.primary {
					t.Errorf("key %s: primary flag not set", b.primary.keyID)
				}
				if b.uid == "" {
					t.Errorf("key %s: no user id kept", b.primary.keyID)
				}
				checkKey(t, &b.primary, secretListing)
				for i := range b.subkeys {
					if b.subkeys[i].primary {
						t.Errorf("subkey %s: primary flag set", b.subkeys[i].keyID)
					}
					checkKey(t, &b.subkeys[i], secretListing)
				}
			}
		})
	}
}

// checkKey verifies the fields every key of a real listing has.
func checkKey(t *testing.T, k *key, secretListing bool) {
	t.Helper()
	if len(k.keyID) != 16 {
		t.Errorf("key id %q is not 16 digits", k.keyID)
	}
	switch len(k.fingerprint) {
	case 40:
		// Version 4: the key id is the low 64 bits of the fingerprint
		// (RFC 9580 section 5.5.4.2).
		if !strings.HasSuffix(k.fingerprint, k.keyID) {
			t.Errorf("key %s: fingerprint %s does not end in the key id", k.keyID, k.fingerprint)
		}
	case 64:
		// Version 5 and 6: the high 64 bits (RFC 9580 section 5.5.4.3).
		if !strings.HasPrefix(k.fingerprint, k.keyID) {
			t.Errorf("key %s: fingerprint %s does not start with the key id", k.keyID, k.fingerprint)
		}
	default:
		t.Errorf("key %s: fingerprint %q has length %d", k.keyID, k.fingerprint, len(k.fingerprint))
	}
	if k.secret != secretListing {
		t.Errorf("key %s: secret = %v in a listing with secret = %v", k.keyID, k.secret, secretListing)
	}
	if k.created.IsZero() {
		t.Errorf("key %s: no creation time", k.keyID)
	}
	if k.expiresBad {
		t.Errorf("key %s: expiration not understood", k.keyID)
	}
	if k.algoID == 0 {
		t.Errorf("key %s: no algorithm id", k.keyID)
	}
}

// TestVerboseListingSameKeys runs the parser over listings made with
// --with-keygrip --with-key-data --with-sig-list, which add grp, pkd, sig and
// rev records. The keys must come out exactly as from the plain listing.
func TestVerboseListingSameKeys(t *testing.T) {
	for _, v := range []string{"gnupg-2.2", "gnupg-2.4", "gnupg-2.5"} {
		t.Run(v, func(t *testing.T) {
			verbose := fixture(t, v+".public-verbose.colons")
			if countRecords(verbose, "sig", "pkd") == 0 {
				t.Fatal("fixture has no sig or pkd records")
			}
			plain, _ := parseAll(t, fixture(t, v+".public.colons"), keepAll)
			rich, _ := parseAll(t, verbose, keepAll)
			if len(plain) != len(rich) {
				t.Fatalf("%d blocks from the plain listing, %d from the verbose one", len(plain), len(rich))
			}
			for i := range plain {
				a, b := *plain[i], *rich[i]
				if b.primary.keygrip == "" {
					t.Errorf("key %s: keygrip not read from the grp record", b.primary.keyID)
				}
				// The keygrip is the one thing only the verbose listing has.
				b.primary.keygrip = ""
				for j := range b.subkeys {
					b.subkeys[j].keygrip = ""
				}
				if fmt.Sprintf("%+v", a) != fmt.Sprintf("%+v", b) {
					t.Errorf("block %d differs:\nplain   %+v\nverbose %+v", i, a, b)
				}
			}
		})
	}
}

// findBlock returns the block whose user id starts with prefix.
func findBlock(t *testing.T, blocks []*block, prefix string) *block {
	t.Helper()
	for _, b := range blocks {
		if strings.HasPrefix(b.uid, prefix) {
			return b
		}
	}
	t.Fatalf("no block with user id %q", prefix)
	return nil
}

func TestParseListingDetails(t *testing.T) {
	blocks, _ := parseAll(t, fixture(t, "gnupg-2.5.secret.colons"), keepAll)

	t.Run("curve25519 key with three subkeys", func(t *testing.T) {
		b := findBlock(t, blocks, "Test Curve25519 ")
		p := b.primary
		if p.algoID != 22 || p.curve != "ed25519" || p.caps != "scESCA" || p.bits != 255 {
			t.Errorf("primary = %+v", p)
		}
		if p.token != "+" || !p.expires.IsZero() || p.validity != '-' {
			t.Errorf("primary token %q, expires %v, validity %q", p.token, p.expires, p.validity)
		}
		if len(p.keygrip) != 40 {
			t.Errorf("keygrip %q", p.keygrip)
		}
		if len(b.subkeys) != 3 {
			t.Fatalf("%d subkeys, want 3", len(b.subkeys))
		}
		want := []struct {
			id    int
			curve string
			caps  string
		}{{18, "cv25519", "e"}, {22, "ed25519", "a"}, {22, "ed25519", "s"}}
		for i, w := range want {
			s := b.subkeys[i]
			if s.algoID != w.id || s.curve != w.curve || s.caps != w.caps {
				t.Errorf("subkey %d = id %d curve %q caps %q, want %+v", i, s.algoID, s.curve, s.caps, w)
			}
		}
		// The signing subkey was made to expire a year after creation.
		sign := b.subkeys[2]
		if got := sign.expires.Sub(sign.created); got != 365*24*time.Hour {
			t.Errorf("signing subkey lifetime = %v, want 365 days", got)
		}
	})

	t.Run("kyber subkey has two keygrips", func(t *testing.T) {
		b := findBlock(t, blocks, "Test Kyber 768 X25519 ")
		s := b.subkeys[0]
		if s.algoID != 8 || s.bits != 768 || s.curve != "ky768_cv25519" || s.compliance != "8" {
			t.Errorf("subkey = %+v", s)
		}
		if len(s.keygrip) != 81 || s.keygrip[40] != ',' {
			t.Errorf("keygrip %q, want two keygrips joined by a comma", s.keygrip)
		}
		if len(s.fingerprint) != 64 {
			t.Errorf("fingerprint %q, want a 64 digit version 5 fingerprint", s.fingerprint)
		}
	})

	t.Run("compliance flags", func(t *testing.T) {
		b := findBlock(t, blocks, "Test Kyber 768 Brainpool ")
		if b.primary.compliance != "23" || b.subkeys[0].compliance != "8 23" {
			t.Errorf("compliance = %q and %q", b.primary.compliance, b.subkeys[0].compliance)
		}
	})

	t.Run("offline primary", func(t *testing.T) {
		b := findBlock(t, blocks, "Test Offline Primary ")
		if b.primary.token != "#" {
			t.Errorf("primary token = %q, want #", b.primary.token)
		}
		for _, s := range b.subkeys {
			if s.token != "+" {
				t.Errorf("subkey %s token = %q, want +", s.keyID, s.token)
			}
		}
	})

	t.Run("validity letters", func(t *testing.T) {
		if b := findBlock(t, blocks, "Test Revoked <"); b.primary.validity != 'r' || b.subkeys[0].validity != 'r' {
			t.Errorf("revoked key: %q, subkey %q", b.primary.validity, b.subkeys[0].validity)
		}
		if b := findBlock(t, blocks, "Test Expired <"); b.primary.validity != 'e' || b.subkeys[0].validity != 'e' {
			t.Errorf("expired key: %q, subkey %q", b.primary.validity, b.subkeys[0].validity)
		}
		b := findBlock(t, blocks, "Test Revoked Subkey ")
		if b.primary.validity != '-' || b.subkeys[0].validity != 'r' || b.subkeys[1].validity != '-' {
			t.Errorf("revoked subkey: %q %q %q", b.primary.validity, b.subkeys[0].validity, b.subkeys[1].validity)
		}
		if b := findBlock(t, blocks, "Test Disabled "); !strings.Contains(b.primary.caps, "D") {
			t.Errorf("disabled key caps = %q, want a D", b.primary.caps)
		}
	})

	t.Run("user id choice and unescaping", func(t *testing.T) {
		// The block lists "Second\x3a UID ...", then the revoked "Test First
		// UID", then "Third UID".
		b := findBlock(t, blocks, "Second: UID with colon ünïcödé <second@example.org>")
		if b.uid != "Second: UID with colon ünïcödé <second@example.org>" {
			t.Errorf("uid = %q", b.uid)
		}
	})
}

func TestParseListingGnuPG14(t *testing.T) {
	// 1.4 prints no validity, no capabilities and no field 15 for secret
	// keys, and its records stop at field 12 or 15.
	blocks, _ := parseAll(t, fixture(t, "gnupg-1.4.secret.colons"), keepAll)
	if len(blocks) != 2 {
		t.Fatalf("%d secret blocks, want 2", len(blocks))
	}
	p := blocks[0].primary
	if p.validity != 0 || p.caps != "" || p.token != "" || p.curve != "" {
		t.Errorf("primary = %+v", p)
	}
	if p.algoID != 1 || p.bits != 2048 || p.expires.IsZero() {
		t.Errorf("primary = %+v", p)
	}
	if blocks[0].uid != "Test RSA 2048 <rsa2048@example.org>" {
		t.Errorf("uid = %q", blocks[0].uid)
	}
	if s := blocks[1].subkeys[0]; s.algoID != 16 || s.bits != 2048 || len(s.fingerprint) != 40 {
		t.Errorf("elgamal subkey = %+v", s)
	}
}

// TestUserIDsOnlyWhenAsked is the privacy property of the parser: without a
// filter that says yes, no user id text is kept at all.
func TestUserIDsOnlyWhenAsked(t *testing.T) {
	data := fixture(t, "gnupg-2.5.public.colons")
	for name, keep := range map[string]uidFilter{"nil filter": nil, "filter says no": keepNone} {
		blocks, _ := parseAll(t, data, keep)
		for _, b := range blocks {
			if b.uid != "" {
				t.Errorf("%s: user id %q kept for key %s", name, b.uid, b.primary.keyID)
			}
		}
	}

	// The filter sees the primary key with its fingerprint already set, and
	// is asked once per block.
	asked := map[string]int{}
	blocks, _ := parseAll(t, data, func(p *key) bool {
		if p.fingerprint == "" {
			t.Errorf("filter called for key %s before its fingerprint was read", p.keyID)
		}
		asked[p.keyID]++
		return p.algoID == 1
	})
	for _, b := range blocks {
		if asked[b.primary.keyID] != 1 {
			t.Errorf("filter asked %d times for key %s", asked[b.primary.keyID], b.primary.keyID)
		}
		if (b.uid != "") != (b.primary.algoID == 1) {
			t.Errorf("key %s (algorithm %d): uid %q", b.primary.keyID, b.primary.algoID, b.uid)
		}
	}
}

const (
	fprA = "AAAAAAAAAAAAAAAAAAAAAAAA0123456789ABCDEF"
	fprB = "BBBBBBBBBBBBBBBBBBBBBBBBFEDCBA9876543210"
	kidA = "0123456789ABCDEF"
	kidB = "FEDCBA9876543210"
)

func TestParseListingMalformed(t *testing.T) {
	pubA := "pub:u:255:22:" + kidA + ":1700000000:::u:::scESC:::::ed25519:::0:\n"
	fprLineA := "fpr:::::::::" + fprA + ":\n"
	subB := "sub:u:255:18:" + kidB + ":1700000000::::::e:::::cv25519::\n"
	fprLineB := "fpr:::::::::" + fprB + ":\n"

	tests := []struct {
		name          string
		in            string
		wantBlocks    int
		wantSubkeys   int
		wantMalformed int
		check         func(t *testing.T, blocks []*block)
	}{
		{name: "empty input", in: ""},
		{name: "only newlines", in: "\n\n\r\n"},
		{name: "no colon anywhere", in: "gpg: keybox created\npub\n"},
		{name: "unknown records only", in: "tru::1:1700000000:0:3:1:5\ncfg:version:2.4.7\nxyz:1:2:3\n"},
		{name: "well formed", in: pubA + fprLineA + subB + fprLineB, wantBlocks: 1, wantSubkeys: 1},
		{name: "no trailing newline", in: pubA + fprLineA + strings.TrimSuffix(subB, "\n"), wantBlocks: 1, wantSubkeys: 1},
		{
			name: "windows line endings", in: strings.ReplaceAll(pubA+fprLineA+subB+fprLineB, "\n", "\r\n"),
			wantBlocks: 1, wantSubkeys: 1,
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].subkeys[0].fingerprint != fprB {
					t.Errorf("subkey fingerprint = %q", blocks[0].subkeys[0].fingerprint)
				}
			},
		},
		{name: "record type only", in: "pub:\n", wantMalformed: 1},
		{name: "truncated before key id", in: "pub:u:255:22\n", wantMalformed: 1},
		{name: "truncated after key id", in: "pub:u:255:22:" + kidA + "\n", wantBlocks: 1},
		{name: "algorithm not a number", in: "pub:u:255:eddsa:" + kidA + ":1700000000:\n", wantMalformed: 1},
		{name: "algorithm negative", in: "pub:u:255:-1:" + kidA + ":1700000000:\n", wantMalformed: 1},
		{name: "algorithm too large", in: "pub:u:255:99999999999999999999:" + kidA + ":\n", wantMalformed: 1},
		{name: "algorithm empty", in: "pub:u:255::" + kidA + ":\n", wantMalformed: 1},
		{name: "key id too short", in: "pub:u:255:22:89ABCDEF:1700000000:\n", wantMalformed: 1},
		{name: "key id not hex", in: "pub:u:255:22:0123456789ABCDEG:1700000000:\n", wantMalformed: 1},
		{name: "key id empty", in: "pub:u:255:22::1700000000:\n", wantMalformed: 1},
		{
			name: "subkey without a primary key", in: subB + fprLineB,
		},
		{
			// The subkeys of an unreadable primary key have nothing to
			// belong to; the next good key is read normally.
			name:       "subkey after unreadable primary key",
			in:         "pub:u:255:x:" + kidA + ":\n" + subB + fprLineB + "uid:u::::::::Lost <lost@example.org>:\n" + pubA + fprLineA,
			wantBlocks: 1, wantMalformed: 1,
			check: func(t *testing.T, blocks []*block) {
				if b := blocks[0]; b.primary.fingerprint != fprA || len(b.subkeys) != 0 || b.uid != "" {
					t.Errorf("block = %+v", b)
				}
			},
		},
		{
			name:       "unreadable subkey is skipped, block kept",
			in:         pubA + fprLineA + "sub:u:255:18:nothex:\n" + fprLineB + subB + fprLineB,
			wantBlocks: 1, wantSubkeys: 1, wantMalformed: 1,
			check: func(t *testing.T, blocks []*block) {
				// The fingerprint after the bad subkey must not land on the
				// primary key or on the wrong subkey.
				if b := blocks[0]; b.primary.fingerprint != fprA || b.subkeys[0].fingerprint != fprB {
					t.Errorf("fingerprints %q / %q", b.primary.fingerprint, b.subkeys[0].fingerprint)
				}
			},
		},
		{
			name: "fingerprint before any key", in: fprLineA + pubA, wantBlocks: 1,
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].primary.fingerprint != "" {
					t.Errorf("fingerprint %q taken from a record before the key", blocks[0].primary.fingerprint)
				}
			},
		},
		{
			name: "second fingerprint is ignored", in: pubA + fprLineA + fprLineB, wantBlocks: 1,
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].primary.fingerprint != fprA {
					t.Errorf("fingerprint = %q", blocks[0].primary.fingerprint)
				}
			},
		},
		{
			name: "fingerprint after the user id is ignored", wantBlocks: 1,
			in: pubA + "uid:u::::::::A <a@example.org>:\n" + fprLineB,
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].primary.fingerprint != "" {
					t.Errorf("fingerprint = %q", blocks[0].primary.fingerprint)
				}
			},
		},
		{
			name: "revocation key record between key and fingerprint", wantBlocks: 1,
			in: pubA + "rvk:::1::::::" + fprB + ":80:\n" + fprLineA,
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].primary.fingerprint != fprA {
					t.Errorf("fingerprint = %q", blocks[0].primary.fingerprint)
				}
			},
		},
		{
			name: "bad fingerprints", wantBlocks: 1, wantSubkeys: 3,
			in: pubA + "fpr:::::::::" + fprA[:39] + ":\n" +
				subB + "fpr:::::::::" + strings.Repeat("Z", 40) + ":\n" +
				subB + "fpr:::::::::\n" +
				subB + "fpr\n",
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].primary.fingerprint != "" {
					t.Errorf("39 digit fingerprint accepted: %q", blocks[0].primary.fingerprint)
				}
				for i, s := range blocks[0].subkeys {
					if s.fingerprint != "" {
						t.Errorf("subkey %d: fingerprint %q accepted", i, s.fingerprint)
					}
				}
			},
		},
		{
			name: "lower case hex is normalised", wantBlocks: 1,
			in: "pub:u:255:22:" + strings.ToLower(kidA) + ":1700000000:\nfpr:::::::::" + strings.ToLower(fprA) + ":\n",
			check: func(t *testing.T, blocks []*block) {
				if p := blocks[0].primary; p.keyID != kidA || p.fingerprint != fprA {
					t.Errorf("key id %q fingerprint %q", p.keyID, p.fingerprint)
				}
			},
		},
		{
			name: "hostile field contents are dropped, not passed on", wantBlocks: 1,
			in: "pub:\x1b[31m:99999999999:22:" + kidA + ":notadate:alsonot::u:::sc\x00ESC:::$(reboot):<script>:../../etc/passwd:23;drop:\n",
			check: func(t *testing.T, blocks []*block) {
				p := blocks[0].primary
				if p.validity != 0 || p.bits != 0 || !p.created.IsZero() || !p.expires.IsZero() || !p.expiresBad {
					t.Errorf("validity %q bits %d created %v expires %v bad %v", p.validity, p.bits, p.created, p.expires, p.expiresBad)
				}
				if p.caps != "" || p.token != "" || p.curve != "" || p.compliance != "" {
					t.Errorf("caps %q token %q curve %q compliance %q", p.caps, p.token, p.curve, p.compliance)
				}
			},
		},
		{
			name: "overlong tokens are dropped", wantBlocks: 1,
			in: "pub:u:255:22:" + kidA + ":1700000000:::u:::" + strings.Repeat("s", 65) + ":::" +
				strings.Repeat("D", 65) + "::" + strings.Repeat("c", 65) + ":" + strings.Repeat("1", 65) + ":\n",
			check: func(t *testing.T, blocks []*block) {
				p := blocks[0].primary
				if p.caps != "" || p.token != "" || p.curve != "" || p.compliance != "" {
					t.Errorf("caps %q token %q curve %q compliance %q", p.caps, p.token, p.curve, p.compliance)
				}
			},
		},
		{
			name: "more fields than known", wantBlocks: 1,
			in: strings.TrimSuffix(pubA, "\n") + strings.Repeat("extra:", 500) + "\n" + fprLineA,
			check: func(t *testing.T, blocks []*block) {
				if p := blocks[0].primary; p.curve != "ed25519" || p.fingerprint != fprA {
					t.Errorf("primary = %+v", p)
				}
			},
		},
		{
			name: "keygrips", wantBlocks: 1, wantSubkeys: 3,
			in: pubA + fprLineA + "grp:::::::::" + fprA + ":\n" +
				subB + "grp:::::::::" + fprA + "," + fprB + ":\n" +
				subB + "grp:::::::::" + fprA + ",:\n" +
				subB + "grp:::::::::" + fprA + "," + fprB + "," + fprA + ":\n",
			check: func(t *testing.T, blocks []*block) {
				b := blocks[0]
				if b.primary.keygrip != fprA || b.subkeys[0].keygrip != fprA+","+fprB {
					t.Errorf("keygrips %q, %q", b.primary.keygrip, b.subkeys[0].keygrip)
				}
				if b.subkeys[1].keygrip != "" || b.subkeys[2].keygrip != "" {
					t.Errorf("malformed keygrips accepted: %q, %q", b.subkeys[1].keygrip, b.subkeys[2].keygrip)
				}
			},
		},
		{
			name: "all user ids revoked: the first is used", wantBlocks: 1,
			in: pubA + fprLineA + "uid:r::::::::Old <old@example.org>:\nuid:e::::::::Older <older@example.org>:\n",
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].uid != "Old <old@example.org>" {
					t.Errorf("uid = %q", blocks[0].uid)
				}
			},
		},
		{
			name: "user attribute and empty user id are not user ids", wantBlocks: 1,
			in: pubA + fprLineA + "uat:u::::1700000000::HASH::1 5001:\nuid:u::::::::\nuid:u\nuid:u::::::::Real <real@example.org>:\n",
			check: func(t *testing.T, blocks []*block) {
				if blocks[0].uid != "Real <real@example.org>" {
					t.Errorf("uid = %q", blocks[0].uid)
				}
			},
		},
		{
			// Without --fixed-list-mode old versions put the user id in the
			// pub record. It is not read from there.
			name: "user id inside the pub record is ignored", wantBlocks: 1,
			in: "pub:-:2048:1:" + kidA + ":2026-12-06:2028-12-05::-:In Pub <inpub@example.org>::scESC:\n",
			check: func(t *testing.T, blocks []*block) {
				p := blocks[0].primary
				if blocks[0].uid != "" {
					t.Errorf("uid = %q", blocks[0].uid)
				}
				if p.created.Format("2006-01-02") != "2026-12-06" || p.expires.Format("2006-01-02") != "2028-12-05" {
					t.Errorf("created %v expires %v", p.created, p.expires)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks, stats := parseAll(t, []byte(tt.in), keepAll)
			subkeys := 0
			for _, b := range blocks {
				subkeys += len(b.subkeys)
			}
			if len(blocks) != tt.wantBlocks || subkeys != tt.wantSubkeys || stats.malformed != tt.wantMalformed {
				t.Fatalf("got %d blocks, %d subkeys, %d malformed; want %d, %d, %d",
					len(blocks), subkeys, stats.malformed, tt.wantBlocks, tt.wantSubkeys, tt.wantMalformed)
			}
			if tt.check != nil {
				tt.check(t, blocks)
			}
		})
	}
}

func TestParseListingLongLines(t *testing.T) {
	pubA := "pub:u:255:22:" + kidA + ":1700000000:::u:::scESC:::::ed25519:::0:\n"
	fprLineA := "fpr:::::::::" + fprA + ":\n"
	long := "pkd:0:999999:" + strings.Repeat("AB", maxLineBytes) + ":\n"
	// A key record padded past the limit is skipped like any other long
	// line: real key records are a few hundred bytes.
	longKey := "pub:u:255:22:" + kidB + ":1700000000:::u:::scESC:::::ed25519:::0:" + strings.Repeat("x", maxLineBytes) + "\n"

	tests := []struct {
		name       string
		in         string
		wantBlocks int
		wantLong   int
	}{
		{"long line between records", pubA + long + fprLineA, 1, 1},
		{"long line first", long + pubA + fprLineA, 1, 1},
		{"long line last, no newline", pubA + fprLineA + strings.TrimSuffix(long, "\n"), 1, 1},
		{"several long lines", long + long + pubA + long + fprLineA + long, 1, 4},
		{"only a long line", strings.Repeat("z", 5*maxLineBytes), 0, 1},
		{"overlong key record", pubA + fprLineA + longKey, 1, 1},
		{"line of exactly the limit", pubA + fprLineA + "sig:" + strings.Repeat("s", maxLineBytes-5) + "\n", 1, 0},
		{"line one over the limit", pubA + fprLineA + "sig:" + strings.Repeat("s", maxLineBytes-4) + "\n", 1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks, stats := parseAll(t, []byte(tt.in), keepAll)
			if len(blocks) != tt.wantBlocks || stats.longLines != tt.wantLong {
				t.Fatalf("got %d blocks and %d long lines, want %d and %d", len(blocks), stats.longLines, tt.wantBlocks, tt.wantLong)
			}
			if len(blocks) == 1 && blocks[0].primary.fingerprint != fprA {
				t.Errorf("fingerprint = %q, want the one after the long line", blocks[0].primary.fingerprint)
			}
		})
	}
}

func TestParseListingSubkeyLimit(t *testing.T) {
	var in strings.Builder
	in.WriteString("pub:u:255:22:" + kidA + ":1700000000:::u:::scESC:::::ed25519:::0:\n")
	const extra = 7
	for i := 0; i < maxSubkeys+extra; i++ {
		fmt.Fprintf(&in, "sub:u:255:18:%016X:1700000000::::::e:::::cv25519::\nfpr:::::::::%040X:\n", i+1, i+1)
	}
	in.WriteString("pub:u:255:22:" + kidB + ":1700000000:::u:::scESC:::::ed25519:::0:\n")
	blocks, _ := parseAll(t, []byte(in.String()), keepAll)
	if len(blocks) != 2 {
		t.Fatalf("%d blocks, want 2", len(blocks))
	}
	b := blocks[0]
	if len(b.subkeys) != maxSubkeys || b.droppedSubkeys != extra {
		t.Errorf("%d subkeys kept and %d dropped, want %d and %d", len(b.subkeys), b.droppedSubkeys, maxSubkeys, extra)
	}
	// The fingerprint of a dropped subkey must not overwrite a kept one.
	last := b.subkeys[maxSubkeys-1]
	if want := fmt.Sprintf("%040X", maxSubkeys); last.fingerprint != want {
		t.Errorf("last kept subkey has fingerprint %s, want %s", last.fingerprint, want)
	}
	if blocks[1].droppedSubkeys != 0 || len(blocks[1].subkeys) != 0 {
		t.Errorf("second block = %+v", blocks[1])
	}
}

// TestParseListingStreams feeds a keyring of 20,000 keys through a reader
// that hands out a few bytes at a time and checks that blocks are delivered
// as they complete, not at the end.
func TestParseListingStreams(t *testing.T) {
	const keys = 20000
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < keys; i++ {
			fmt.Fprintf(pw, "pub:-:255:22:%016X:1700000000:::-:::scESC:::::ed25519:::0:\nfpr:::::::::%040X:\n"+
				"uid:-::::1700000000::HASH::Person %d <p%d@example.net>::::::::::0:\n"+
				"sub:-:255:18:%016X:1700000000::::::e:::::cv25519::\nfpr:::::::::%040X:\n",
				i, i, i, i, i+keys, i+keys)
		}
		pw.Close()
	}()
	seen := 0
	stats, err := parseListing(context.Background(), iotestOneByte{pr}, nil, func(b *block) error {
		want := fmt.Sprintf("%016X", seen)
		if b.primary.keyID != want || len(b.subkeys) != 1 || b.uid != "" {
			return fmt.Errorf("block %d = %+v", seen, b)
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != keys || stats.blocks != keys {
		t.Errorf("saw %d blocks, stats %+v, want %d", seen, stats, keys)
	}
}

// iotestOneByte returns at most 7 bytes per Read, so records straddle reads.
type iotestOneByte struct{ r io.Reader }

func (o iotestOneByte) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	return o.r.Read(p)
}

func TestParseListingStops(t *testing.T) {
	data := fixture(t, "gnupg-2.5.public.colons")

	t.Run("callback error", func(t *testing.T) {
		stop := errors.New("stop")
		calls := 0
		_, err := parseListing(context.Background(), bytes.NewReader(data), nil, func(*block) error {
			calls++
			if calls == 3 {
				return stop
			}
			return nil
		})
		if !errors.Is(err, stop) || calls != 3 {
			t.Errorf("err = %v after %d calls, want the callback error after 3", err, calls)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		stats, err := parseListing(ctx, bytes.NewReader(data), nil, func(*block) error { return nil })
		if !errors.Is(err, context.Canceled) || stats.blocks != 0 {
			t.Errorf("err = %v, %d blocks; want context.Canceled before any block", err, stats.blocks)
		}
	})

	t.Run("reader error", func(t *testing.T) {
		broken := errors.New("pipe broke")
		r := io.MultiReader(bytes.NewReader(data[:2000]), errReader{broken})
		stats, err := parseListing(context.Background(), r, nil, func(*block) error { return nil })
		if !errors.Is(err, broken) {
			t.Errorf("err = %v, want the reader's error", err)
		}
		if stats.blocks == 0 {
			t.Error("blocks read before the error should have been delivered")
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestParseTime(t *testing.T) {
	tests := []struct {
		in   string
		want string // RFC 3339, "" for not a date
	}{
		{"1796593310", "2026-12-06T21:41:50Z"},
		{"1", "1970-01-01T00:00:01Z"},
		{"253402300799", "9999-12-31T23:59:59Z"},
		{"19660205T091500", "1966-02-05T09:15:00Z"}, // the ISO form DETAILS announces
		{"2026-12-06", "2026-12-06T00:00:00Z"},      // old gpg without --fixed-list-mode
		{"", ""},
		{"0", ""},
		{"-1", ""},
		{"253402300800", ""}, // year 10000
		{"99999999999999999999999", ""},
		{"1796593310x", ""},
		{" 1796593310", ""},
		{"0x10", ""},
		{"1e9", ""},
		{"2026-13-45", ""},
		{"20261306T250000", ""},
		{"T", ""},
		{"never", ""},
	}
	for _, tt := range tests {
		got, ok := parseTime(tt.in)
		switch {
		case tt.want == "" && (ok || !got.IsZero()):
			t.Errorf("parseTime(%q) = %v, %v; want no date", tt.in, got, ok)
		case tt.want != "" && (!ok || got.Format(time.RFC3339) != tt.want):
			t.Errorf("parseTime(%q) = %v, %v; want %s", tt.in, got.Format(time.RFC3339), ok, tt.want)
		}
	}
}

func TestParseBits(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"4096", 4096}, {"255", 255}, {"0", 0}, {"65536", 65536},
		{"65537", 0}, {"", 0}, {"-1", 0}, {"4096 ", 0}, {"4e3", 0}, {"99999999999999999999", 0},
	}
	for _, tt := range tests {
		if got := parseBits(tt.in); got != tt.want {
			t.Errorf("parseBits(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestUnescape(t *testing.T) {
	tests := []struct{ in, want string }{
		{`plain`, "plain"},
		{``, ""},
		{`Second\x3a UID`, "Second: UID"},
		{`a\x3A\x3ab`, "a::b"},
		{`back\\slash`, `back\slash`},
		{`line\nbreak\rcr\ttab`, "line\nbreak\rcr\\ttab"}, // \t is not something gpg emits
		{`\f\v\b\0`, "\f\v\b\x00"},
		{`trailing\`, `trailing\`},
		{`\x`, `\x`},
		{`\x3`, `\x3`},
		{`\xZZ`, `\xZZ`},
		{`\x3`, `\x3`},
		{`\x41\x`, `A\x`},
		{`\\x3a`, `\x3a`},
		{`ünïcödé`, "ünïcödé"},
	}
	for _, tt := range tests {
		if got := unescape(tt.in); got != tt.want {
			t.Errorf("unescape(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCleanUserID(t *testing.T) {
	long := strings.Repeat("é", maxUIDBytes) // two bytes each
	tests := []struct {
		name, in, want string
	}{
		{"plain", "Alice <alice@example.org>", "Alice <alice@example.org>"},
		{"escaped colon", `A\x3a B`, "A: B"},
		{"control characters become spaces", `A\nB\x1b[31mC\x7fD`, "A B [31mC D"},
		{"c1 controls too", "A\u0085B", "A B"},
		{"surrounding space trimmed", `  \n A \n `, "A"},
		{"invalid utf-8 replaced", "A\xff\xfeB", "A\ufffdB"},
		{"escaped invalid utf-8 replaced", `A\xffB`, "A\ufffdB"},
		{"only control characters", `\n\r\0`, ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cleanUserID(tt.in); got != tt.want {
				t.Errorf("cleanUserID(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}

	t.Run("cut at a character boundary", func(t *testing.T) {
		got := cleanUserID(long)
		if len(got) > maxUIDBytes || !utf8.ValidString(got) || !strings.HasPrefix(long, got) {
			t.Errorf("got %d bytes, valid = %v", len(got), utf8.ValidString(got))
		}
		if len(got) < maxUIDBytes-utf8.UTFMax {
			t.Errorf("cut to %d bytes, far below the limit of %d", len(got), maxUIDBytes)
		}
		// An odd offset forces the cut into the middle of a character.
		got = cleanUserID("x" + long)
		if len(got) > maxUIDBytes || !utf8.ValidString(got) {
			t.Errorf("got %d bytes, valid = %v", len(got), utf8.ValidString(got))
		}
	})
}

func TestCleanFingerprintAndKeygrip(t *testing.T) {
	v3 := strings.Repeat("ab", 16)
	v4 := strings.Repeat("cd", 20)
	v5 := strings.Repeat("ef", 32)
	for _, ok := range []string{v3, v4, v5} {
		if got := cleanFingerprint(ok); got != strings.ToUpper(ok) {
			t.Errorf("cleanFingerprint(%d digits) = %q", len(ok), got)
		}
	}
	for _, bad := range []string{"", "abcd", v4[:39], v4 + "0", v5 + "00", strings.Repeat("g", 40), v4[:38] + " 0", " " + v4[:39]} {
		if got := cleanFingerprint(bad); got != "" {
			t.Errorf("cleanFingerprint(%q) = %q, want it rejected", bad, got)
		}
	}
	if got := cleanKeygrip(v4); got != strings.ToUpper(v4) {
		t.Errorf("cleanKeygrip(single) = %q", got)
	}
	if got := cleanKeygrip(v4 + "," + v4); got != strings.ToUpper(v4+","+v4) {
		t.Errorf("cleanKeygrip(pair) = %q", got)
	}
	for _, bad := range []string{"", ",", v4 + ",", "," + v4, v4 + "," + v3, v4 + ";" + v4, v5} {
		if got := cleanKeygrip(bad); got != "" {
			t.Errorf("cleanKeygrip(%q) = %q, want it rejected", bad, got)
		}
	}
}

func TestField(t *testing.T) {
	f := splitFields("a:b:c")
	tests := []struct {
		n    int
		want string
	}{{1, "a"}, {2, "b"}, {3, "c"}, {4, ""}, {0, ""}, {-1, ""}, {lastField, ""}, {lastField + 1, ""}, {1 << 30, ""}}
	for _, tt := range tests {
		if got := field(f, tt.n); got != tt.want {
			t.Errorf("field(%d) = %q, want %q", tt.n, got, tt.want)
		}
	}
	// Fields past the last one read stay in one unsplit remainder that
	// field never returns.
	many := splitFields(strings.Repeat("x:", 100))
	if len(many) != lastField+1 {
		t.Fatalf("split into %d parts, want %d", len(many), lastField+1)
	}
	if got := field(many, lastField); got != "x" {
		t.Errorf("field(lastField) = %q", got)
	}
	if got := field(many, lastField+1); got != "" {
		t.Errorf("field past the last one = %q", got)
	}
}
