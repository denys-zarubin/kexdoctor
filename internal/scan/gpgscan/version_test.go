package gpgscan

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseVersionFixtures(t *testing.T) {
	tests := []struct {
		file      string
		version   string
		libgcrypt string
		pubkey    []string
		keyStore  bool
	}{
		{
			file: "gnupg-1.4.version", version: "1.4.23", libgcrypt: "",
			pubkey: []string{"RSA", "RSA-E", "RSA-S", "ELG-E", "DSA"},
		},
		{
			file: "gnupg-2.2.version", version: "2.2.20", libgcrypt: "1.8.5",
			pubkey:   []string{"RSA", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"},
			keyStore: true,
		},
		{
			file: "gnupg-2.4.version", version: "2.4.7", libgcrypt: "1.11.0",
			pubkey:   []string{"RSA", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"},
			keyStore: true,
		},
		{
			file: "gnupg-2.5.version", version: "2.5.24", libgcrypt: "1.12.4",
			pubkey:   []string{"RSA", "Kyber", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"},
			keyStore: true,
		},
		{
			// With allow-9980 the list wraps onto two continuation lines.
			file: "gnupg-2.5-allow9980.version", version: "2.5.24", libgcrypt: "1.12.4",
			pubkey: []string{
				"RSA", "Kyber", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA", "ietf25", "ietf27",
				"mlk768", "mlk1024", "mlk768_np384", "mlk1024_np521", "mlk768_bp384", "mlk1024_bp512",
			},
			keyStore: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			v := parseVersion(fixture(t, tt.file))
			if v.version != tt.version || v.libgcrypt != tt.libgcrypt {
				t.Errorf("version %q libgcrypt %q, want %q and %q", v.version, v.libgcrypt, tt.version, tt.libgcrypt)
			}
			if want := "gpg (GnuPG) " + tt.version; v.banner != want {
				t.Errorf("banner = %q, want %q", v.banner, want)
			}
			if !strings.HasPrefix(v.home, "/tmp/") {
				t.Errorf("home = %q, want the scratch home of the fixture run", v.home)
			}
			if !reflect.DeepEqual(v.pubkey, tt.pubkey) {
				t.Errorf("pubkey = %q\nwant     %q", v.pubkey, tt.pubkey)
			}
			if v.usesKeyStore() != tt.keyStore {
				t.Errorf("usesKeyStore = %v, want %v", v.usesKeyStore(), tt.keyStore)
			}
		})
	}
}

func TestParseVersionVariants(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want versionInfo
	}{
		{name: "empty", in: ""},
		{name: "not gpg at all", in: "command not found\n", want: versionInfo{banner: "command not found"}},
		{
			name: "macOS GPG Suite",
			in:   "gpg (GnuPG/MacGPG2) 2.2.41\nlibgcrypt 1.8.10\nHome: /Users/alice/.gnupg\n",
			want: versionInfo{banner: "gpg (GnuPG/MacGPG2) 2.2.41", version: "2.2.41", libgcrypt: "1.8.10", home: "/Users/alice/.gnupg"},
		},
		{
			name: "development version",
			in:   "gpg (GnuPG) 2.5.25-beta12\nlibgcrypt 1.12.0-unknown\n",
			want: versionInfo{banner: "gpg (GnuPG) 2.5.25-beta12", version: "2.5.25-beta12", libgcrypt: "1.12.0-unknown"},
		},
		{
			name: "GnuPG 1.4 prints the home with a tilde",
			in:   "gpg (GnuPG) 1.4.23\nHome: ~/.gnupg\nPubkey: RSA, RSA-E\n",
			want: versionInfo{banner: "gpg (GnuPG) 1.4.23", version: "1.4.23", home: "~/.gnupg", pubkey: []string{"RSA", "RSA-E"}},
		},
		{
			name: "windows line endings",
			in:   "gpg (GnuPG) 2.4.7\r\nlibgcrypt 1.11.0\r\nHome: C:/Users/alice/AppData/Roaming/gnupg\r\nPubkey: RSA, ELG\r\n",
			want: versionInfo{
				banner: "gpg (GnuPG) 2.4.7", version: "2.4.7", libgcrypt: "1.11.0",
				home: "C:/Users/alice/AppData/Roaming/gnupg", pubkey: []string{"RSA", "ELG"},
			},
		},
		{
			// A user with "verbose" in gpg.conf gets ids after the names.
			name: "verbose list with ids",
			in:   "gpg (GnuPG) 2.4.7\nPubkey: RSA (1), ELG (16), DSA (17), ECDH (18),\n        ECDSA (19), EDDSA (22)\nCipher: IDEA (S1)\n",
			want: versionInfo{banner: "gpg (GnuPG) 2.4.7", version: "2.4.7", pubkey: []string{"RSA", "ELG", "DSA", "ECDH", "ECDSA", "EDDSA"}},
		},
		{
			name: "list ends at the next label, not at the next comma",
			in:   "gpg (GnuPG) 2.4.7\nPubkey: RSA, ELG\nCipher: IDEA, 3DES\n        CAMELLIA128\n",
			want: versionInfo{banner: "gpg (GnuPG) 2.4.7", version: "2.4.7", pubkey: []string{"RSA", "ELG"}},
		},
		{
			name: "entries with odd characters are dropped",
			in:   "gpg (GnuPG) 2.4.7\nPubkey: RSA, <b>x</b>, , \x1b[31mDSA, ECDH\n",
			want: versionInfo{banner: "gpg (GnuPG) 2.4.7", version: "2.4.7", pubkey: []string{"RSA", "ECDH"}},
		},
		{
			name: "version that is not one",
			in:   "gpg (GnuPG) <script>\nlibgcrypt ../../x\n",
			want: versionInfo{banner: "gpg (GnuPG) <script>"},
		},
		{
			name: "single word banner",
			in:   "2.4.7\n",
			want: versionInfo{banner: "2.4.7"},
		},
		{
			name: "control characters in the home line",
			in:   "gpg (GnuPG) 2.4.7\nHome: /home/a\x1b[2Jb\x00c\n",
			want: versionInfo{banner: "gpg (GnuPG) 2.4.7", version: "2.4.7", home: "/home/a [2Jb c"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseVersion([]byte(tt.in)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseVersion:\ngot  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseVersionBounds(t *testing.T) {
	// A list far longer than any gpg prints is cut, not rejected.
	in := "gpg (GnuPG) 2.4.7\nPubkey: " + strings.Repeat("RSA, ", 10*maxPubkeyEntries) + "\n"
	if v := parseVersion([]byte(in)); len(v.pubkey) != maxPubkeyEntries {
		t.Errorf("%d pubkey entries kept, want %d", len(v.pubkey), maxPubkeyEntries)
	}
	// Lines past the first few dozen are not read.
	in = "gpg (GnuPG) 2.4.7\n" + strings.Repeat("filler\n", maxVersionLines) + "Home: /late\n"
	if v := parseVersion([]byte(in)); v.home != "" {
		t.Errorf("home = %q read from line %d", v.home, maxVersionLines+2)
	}
	// Huge output is cut before it is split.
	in = "gpg (GnuPG) 2.4.7\n" + strings.Repeat("x", 2*maxVersionBytes) + "\nHome: /late\n"
	if v := parseVersion([]byte(in)); v.home != "" || v.version != "2.4.7" {
		t.Errorf("got %+v", v)
	}
	long := "gpg " + strings.Repeat("é", 400) + " 2.4.7\n"
	if v := parseVersion([]byte(long)); len(v.banner) > 256 || v.version != "2.4.7" {
		t.Errorf("banner of %d bytes, version %q", len(v.banner), v.version)
	}
}

func TestMajorMinor(t *testing.T) {
	tests := []struct {
		in           string
		major, minor int
		ok           bool
	}{
		{"2.4.7", 2, 4, true},
		{"2.5.24", 2, 5, true},
		{"1.4.23", 1, 4, true},
		{"2.1", 2, 1, true},
		{"2.5-beta3", 2, 5, true},
		{"3.0.0", 3, 0, true},
		{"2", 0, 0, false},
		{"", 0, 0, false},
		{"a.b", 0, 0, false},
		{"2.x", 0, 0, false},
		{"-2.4", 0, 0, false},
		{"99999999999999999999.1", 0, 0, false},
	}
	for _, tt := range tests {
		major, minor, ok := majorMinor(tt.in)
		if major != tt.major || minor != tt.minor || ok != tt.ok {
			t.Errorf("majorMinor(%q) = %d, %d, %v; want %d, %d, %v", tt.in, major, minor, ok, tt.major, tt.minor, tt.ok)
		}
	}
}

func TestUsesKeyStore(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"1.4.23", false},
		{"2.0.30", false},
		{"2.1.0", true},
		{"2.2.41", true},
		{"2.5.24", true},
		{"3.0.0", true},
		{"", true}, // unknown counts as current
	}
	for _, tt := range tests {
		if got := (versionInfo{version: tt.version}).usesKeyStore(); got != tt.want {
			t.Errorf("version %q: usesKeyStore = %v, want %v", tt.version, got, tt.want)
		}
	}
}
