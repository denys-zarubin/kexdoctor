package sshwire

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSoftware(t *testing.T) {
	tests := []struct {
		in                        string
		product, version, comment string
		major, minor              int
	}{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH", "9.6p1", "Ubuntu-3ubuntu13.5", 9, 6},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH", "9.6p1", "Ubuntu-3ubuntu13.5", 9, 6},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10\r\n", "OpenSSH", "9.2p1", "Debian-2+deb12u10", 9, 2},
		{"SSH-2.0-OpenSSH_10.6", "OpenSSH", "10.6", "", 10, 6},
		{"SSH-2.0-OpenSSH_for_Windows_9.5", "OpenSSH", "9.5", "", 9, 5},
		{"SSH-1.99-OpenSSH_3.9p1", "OpenSSH", "3.9p1", "", 3, 9},
		{"SSH-2.0-dropbear_2022.83", "dropbear", "2022.83", "", 2022, 83},
		{"SSH-2.0-dropbear", "dropbear", "", "", 0, 0},
		{"SSH-2.0-libssh_0.10.6", "libssh", "0.10.6", "", 0, 10},
		{"SSH-2.0-libssh-0.6.3", "libssh", "0.6.3", "", 0, 6},
		{"SSH-2.0-libssh2_1.11.0", "libssh2", "1.11.0", "", 1, 11},
		{"SSH-2.0-Go", "Go", "", "", 0, 0},
		{"SSH-2.0-APACHE-SSHD-2.9.2", "APACHE-SSHD", "2.9.2", "", 2, 9},
		{"SSH-2.0-PuTTY_Release_0.80", "PuTTY", "0.80", "", 0, 80},
		{"SSH-2.0-Cisco-1.25", "Cisco", "1.25", "", 1, 25},
		{"SSH-2.0-AsyncSSH_2.14.2", "AsyncSSH", "2.14.2", "", 2, 14},
		{"SSH-2.0-paramiko_3.4.0", "paramiko", "3.4.0", "", 3, 4},
		{"SSH-2.0-mod_sftp", "mod_sftp", "", "", 0, 0},
		{"SSH-2.0-ROSSSH", "ROSSSH", "", "", 0, 0},
		{"SSH-2.0-Srv_7", "Srv", "7", "", 7, 0},
		{"SSH-2.0-Srv_7.x", "Srv", "7.x", "", 7, 0},
		{"SSH-2.0-Srv_99999999999.99999999999", "Srv", "99999999999.99999999999", "", 0, 0},
		{"SSH-2.0-9.9 trailing  words ", "9.9", "", "trailing  words", 0, 0},
		{"SSH-2.0-", "", "", "", 0, 0},
		{"SSH-", "SSH-", "", "", 0, 0},
		{"", "", "", "", 0, 0},
		{"_", "_", "", "", 0, 0},
		{"_1", "", "1", "", 1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got := ParseSoftware(tc.in)
			want := Software{
				Product: tc.product, Version: tc.version, Major: tc.major, Minor: tc.minor,
				Comment: tc.comment, Raw: strings.TrimRight(tc.in, "\r\n"),
			}
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// Every recorded server banner must yield a product and a version.
func TestParseSoftwareRecordedBanners(t *testing.T) {
	for banner, want := range map[string][2]string{
		"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13": {"OpenSSH", "8.2p1"},
		"SSH-2.0-dropbear_2026.94":                 {"dropbear", "2026.94"},
	} {
		got := ParseSoftware(banner)
		if got.Product != want[0] || got.Version != want[1] {
			t.Errorf("%q: got %+v", banner, got)
		}
	}
}

func TestParseNameList(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{",", nil},
		{"none", []string{"none"}},
		{"zlib,none", []string{"zlib", "none"}},
		{"a,,b,", []string{"a", "b"}},
		{",curve25519-sha256@libssh.org", []string{"curve25519-sha256@libssh.org"}},
		{"a b,c", []string{"a b", "c"}}, // splitting only; validation is the caller's
	}
	for _, tc := range tests {
		if got := ParseNameList(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseNameList(%q) = %#v, want %#v", tc.in, got, tc.want)
		}
	}
}

func FuzzParseSoftware(f *testing.F) {
	for _, s := range []string{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "dropbear_2022.83", "SSH-", "_1.", "a-9/8_7 b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		sw := ParseSoftware(s)
		if sw.Major < 0 || sw.Minor < 0 || !strings.HasPrefix(s, sw.Raw) {
			t.Fatalf("%q -> %+v", s, sw)
		}
		if sw.Version == "" && (sw.Major != 0 || sw.Minor != 0) {
			t.Fatalf("%q: numbers without a version: %+v", s, sw)
		}
	})
}
