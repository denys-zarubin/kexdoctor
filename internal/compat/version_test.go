package compat

import "testing"

func TestParseVersion(t *testing.T) {
	// Real strings: ssh -V and openssl version output saved under
	// .research/ground/<image>/ssh-V.txt and openssl-version.txt, package
	// versions and banners quoted in .research/02-openssh.md.
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"9.6p1", "9.6p1", true},
		{"10.6p2", "10.6p2", true},
		{"3.5.10", "3.5.10", true},
		{"1.106.3", "1.106.3", true},
		{"v1.9.0", "1.9.0", true},
		{"9.6p1 Ubuntu-3ubuntu13.20", "9.6p1", true},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024", "9.6p1", true},
		{"OpenSSH_8.2p1 Ubuntu-4ubuntu0.13, OpenSSL 1.1.1f  31 Mar 2020", "8.2p1", true},
		{"OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026", "9.2p1", true},
		{"OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.10 1 Dec 2026", "10.0p2", true},
		{"OpenSSH_10.6p2 Debian-1, OpenSSL 3.6.5 29 Sep 2026", "10.6p2", true},
		{"OpenSSH_10.5p1, LibreSSL 3.3.6", "10.5p1", true},
		{"OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017", "7.4p1", true},
		{"OpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021", "8.0p1", true},
		{"OpenSSH_9.3p2, OpenSSL 3.1.8 11 Feb 2025", "9.3p2", true},
		{"OpenSSH_10.6p1, OpenSSL 4.0.3 29 Sep 2026", "10.6p1", true},
		{"OpenSSL 3.0.13 30 Jan 2024", "3.0.13", true},
		{"OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)", "3.0.13", true},
		{"OpenSSL 1.1.1w  11 Sep 2023", "1.1.1w", true},
		{"OpenSSL 1.0.2k-fips  26 Jan 2017", "1.0.2k", true},
		{"OpenSSL 1.1.1k  FIPS 25 Mar 2021", "1.1.1k", true},
		{"OpenSSL 4.1.0 23 Oct 2026", "4.1.0", true},
		{"LibreSSL 3.3.6", "3.3.6", true},
		{"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4", "10.0p2", true},
		{"SSH-2.0-OpenSSH_9.9", "9.9", true},
		{"SSH-2.0-OpenSSH_7.6p1 Trisquel", "7.6p1", true},
		{"1:9.2p1-2+deb12u10", "9.2p1", true},
		{"1:10.0p1-7+deb13u4", "10.0p1", true},
		{"10.6_p2-r0", "10.6p2", true},
		{"9.9p1-17.el9_9", "9.9p1", true},
		{"10.0.0.0p2-Preview", "10.0.0.0p2", true},
		{"go1.27.3", "1.27.3", true},
		{"go version go1.27.3 darwin/arm64", "1.27.3", true},
		{"gpg (GnuPG) 2.5.22", "2.5.22", true},
		{"3.5.0-rc1", "3.5.0", true},
		{"2025.87", "2025.87", true},
		{"27", "27", true},
		{"  5.7.4  ", "5.7.4", true},
		{"1.2.3.4.5.6.7.8", "1.2.3.4.5.6", true},
		{"99999999999999999999.1", "999999999.1", true},
		{"", "0", false},
		{"unknown", "0", false},
		{"p1", "1", true},
	}
	for _, tt := range tests {
		v, ok := ParseVersion(tt.in)
		if ok != tt.ok || v.String() != tt.want {
			t.Errorf("ParseVersion(%q) = %q, %v; want %q, %v", tt.in, v.String(), ok, tt.want, tt.ok)
		}
	}
}

func TestVersionCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"9.6p1", "9.9p1", -1},
		{"9.9p1", "9.9", 1},
		{"9.9", "9.9p1", -1},
		{"9.9p1", "9.9p2", -1},
		{"10.0p2", "9.9p2", 1},
		{"10.6p2", "10.6p2", 0},
		{"10.6p1", "10.6p2", -1},
		{"10.0", "10.0.0", 0},
		{"10", "10.0", 0},
		{"3.5.10", "3.5.9", 1},
		{"3.0.13", "3.5.0", -1},
		{"1.106.3", "1.106", 1},
		{"1.104.2", "1.106", -1},
		{"1.1.1w", "1.1.1k", 1},
		{"1.1.1", "1.1.1a", -1},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.20", "9.6p1", 0},
		{"v0.29.8", "0.29.8", 0},
		{"5.7.4", "5.7", 1},
		{"8.7p1", "8.8", -1},
	}
	for _, tt := range tests {
		a, ok1 := ParseVersion(tt.a)
		b, ok2 := ParseVersion(tt.b)
		if !ok1 || !ok2 {
			t.Fatalf("cannot parse %q or %q", tt.a, tt.b)
		}
		if got := a.Compare(b); got != tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := b.Compare(a); got != -tt.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func TestVersionBounds(t *testing.T) {
	v := func(s string) Version {
		x, ok := ParseVersion(s)
		if !ok {
			t.Fatalf("cannot parse %q", s)
		}
		return x
	}
	if !v("8.7p1").atMost(v("8.7")) {
		t.Error("8.7p1 should be within until 8.7")
	}
	if v("8.8p1").atMost(v("8.7")) {
		t.Error("8.8p1 should be past until 8.7")
	}
	if v("10.6p2").atMost(v("10.6p1")) {
		t.Error("10.6p2 should be past until 10.6p1")
	}
	if !v("9.9p1").atLeast(v("9.9")) {
		t.Error("9.9p1 should meet since 9.9")
	}
	if v("10.6p1").atLeast(v("10.6p2")) {
		t.Error("10.6p1 should not meet since 10.6p2")
	}
	if (Version{}).String() != "0" {
		t.Errorf("zero Version prints %q", (Version{}).String())
	}
}

func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"9.6p1", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024", "1.1.1w", "", ".", "1.", "p", "1:9.2p1", "10.6_p2", "\x00\xff9.9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := ParseVersion(s)
		out := v.String()
		if !ok {
			return
		}
		// The canonical form must parse back to the same version.
		w, ok2 := ParseVersion(out)
		if !ok2 || w.Compare(v) != 0 || w.String() != out {
			t.Fatalf("ParseVersion(%q) = %q, which re-parses as %q (%v)", s, out, w.String(), ok2)
		}
	})
}
