package sysscan

import (
	"reflect"
	"testing"
)

// parserCase is one input for a version parser. attrs lists every extra
// attribute the parser must set, and no others.
type parserCase struct {
	in      string
	version string // "" means the parser must reject the input
	name    string // product override, when the parser sets one
	attrs   map[string]string
}

func runParserCases(t *testing.T, parse func(string) (found, bool), cases []parserCase) {
	t.Helper()
	for _, tt := range cases {
		got, ok := parse(tt.in)
		if ok != (tt.version != "") {
			t.Errorf("%q: ok = %v, want %v", tt.in, ok, tt.version != "")
			continue
		}
		if !ok {
			continue
		}
		if got.version != tt.version || got.name != tt.name {
			t.Errorf("%q: version %q name %q, want %q %q", tt.in, got.version, got.name, tt.version, tt.name)
		}
		if len(got.attrs) != 0 || len(tt.attrs) != 0 {
			if !reflect.DeepEqual(got.attrs, tt.attrs) {
				t.Errorf("%q: attrs %v, want %v", tt.in, got.attrs, tt.attrs)
			}
		}
		if got.raw == "" || got.raw != firstLineContaining(tt.in, got.raw) {
			t.Errorf("%q: raw %q is not a line of the input", tt.in, got.raw)
		}
	}
}

// firstLineContaining returns the trimmed input line equal to want, or "".
func firstLineContaining(text, want string) string {
	for _, line := range splitLines(text) {
		if trimmed := trimSpace(line); trimmed == want {
			return trimmed
		}
	}
	return ""
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

func TestParseBareVersion(t *testing.T) {
	runParserCases(t, parseBareVersion, []parserCase{
		// age --version
		{in: "v1.3.2\n", version: "1.3.2"},
		{in: "v1.4.0\n", version: "1.4.0"},
		{in: "1.1.1\n", version: "1.1.1"},
		{in: "1.0.0\n", version: "1.0.0"},
		// tailscale version
		{in: "1.104.2\n  tailscale commit: e26db7a5797683ec99ad1516c40b628c7f2dfd71\n  long version: 1.104.2-te26db7a57\n  go version: go1.27.3\n", version: "1.104.2"},
		{in: "1.104.7\n  tailscale commit: AlpineLinux\n", version: "1.104.7"},
		// caddy version
		{in: "v2.11.7 h1:yj0Y4fYZGPkSvibBJ1sTWE33xC0fxztVyXEW5iIdUT4=\n", version: "2.11.7"},
		{in: "v2.11.9\n", version: "2.11.9"},
		{in: "2.6.2\n", version: "2.6.2"},
		{in: "v2.6.4\n", version: "2.6.4"},
		// node --version
		{in: "v26.12.1\n", version: "26.12.1"},
		{in: "v10.19.0\n", version: "10.19.0"},
		// not versions
		{in: "(devel)\n"},
		{in: ""},
		{in: "\n\n"},
		{in: "command not found\n"},
		{in: "vNext\n"},
	})
}

func TestParseGnuTLS(t *testing.T) {
	runParserCases(t, parseGnuTLS, []parserCase{
		{in: "gnutls-cli 3.8.13\nCopyright (C) 2000-2023 Free Software Foundation, and others\n", version: "3.8.13"},
		{in: "gnutls-cli 3.8.14\n", version: "3.8.14"},
		{in: "gnutls-cli 3.7.9\n", version: "3.7.9"},
		{in: "gnutls-cli 3.6.13\nCopyright (C) 2000-2025 Free Software Foundation, and others, all rights reserved.\n", version: "3.6.13"},
		{in: "gnutls-cli 3.3.29\n", version: "3.3.29"},
		{in: "gnutls-serv 3.8.3\n"},
		{in: "gnutls-cli \n"},
		{in: ""},
	})
}

func TestParseCurl(t *testing.T) {
	runParserCases(t, parseCurl, []parserCase{
		// Real first lines of `curl -V`.
		{in: "curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.69.0\nRelease-Date: 2024-03-27\n",
			version: "8.7.1", attrs: map[string]string{"tls_backend": "LibreSSL/3.3.6", "tls_backend_inactive": "SecureTransport", "ssl_library": "LibreSSL 3.3.6"}},
		{in: "curl 8.23.0 (aarch64-alpine-linux-musl) libcurl/8.23.0 OpenSSL/3.5.10 zlib/1.4 brotli/1.2.1 zstd/1.6.0 c-ares/1.34.9 libidn2/2.3.8 libpsl/0.21.5 nghttp2/1.71.0",
			version: "8.23.0", attrs: map[string]string{"tls_backend": "OpenSSL/3.5.10", "ssl_library": "OpenSSL 3.5.10"}},
		{in: "curl 7.88.1 (aarch64-unknown-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.22 zlib/1.2.13 brotli/1.0.9 zstd/1.5.4 libidn2/2.3.3 libpsl/0.21.2 (+libidn2/2.3.3) libssh2/1.10.0 nghttp2/1.52.0 librtmp/2.3 OpenLDAP/2.5.13",
			version: "7.88.1", attrs: map[string]string{"tls_backend": "OpenSSL/3.0.22", "ssl_library": "OpenSSL 3.0.22"}},
		{in: "curl 8.21.0 (aarch64-redhat-linux-gnu) libcurl/8.21.0 OpenSSL/4.0.3 zlib/1.3.1.zlib-ng brotli/1.2.1 zstd/1.5.7 libidn2/2.3.8 libpsl/0.23.1 libssh/0.12.2/openssl/zlib nghttp2/1.69.0 ngtcp2/1.22.1 nghttp3/1.18.0 mit-krb5/1.22.2 OpenLDAP/2.6.15",
			version: "8.21.0", attrs: map[string]string{"tls_backend": "OpenSSL/4.0.3", "ssl_library": "OpenSSL 4.0.3"}},
		{in: "curl 7.68.0 (aarch64-unknown-linux-gnu) libcurl/7.68.0 OpenSSL/1.1.1f zlib/1.2.11 brotli/1.0.7 libidn2/2.2.0 libpsl/0.21.0 (+libidn2/2.2.0) libssh/0.9.3/openssl/zlib nghttp2/1.40.0 librtmp/2.3",
			version: "7.68.0", attrs: map[string]string{"tls_backend": "OpenSSL/1.1.1f", "ssl_library": "OpenSSL 1.1.1f"}},
		{in: "curl 8.3.0 (aarch64-koji-linux-gnu) libcurl/8.3.0 OpenSSL/1.0.2k-fips zlib/1.2.7 libidn2/2.3.0 libpsl/0.21.5 (+libidn2/2.3.0) libssh2/1.4.3 nghttp2/1.52.0 OpenLDAP/2.4.44",
			version: "8.3.0", attrs: map[string]string{"tls_backend": "OpenSSL/1.0.2k-fips", "ssl_library": "OpenSSL 1.0.2k"}},
		// Other backends, written out from the format curl uses.
		{in: "curl 8.4.0 (Windows) libcurl/8.4.0 Schannel WinIDN", version: "8.4.0", attrs: map[string]string{"tls_backend": "Schannel", "ssl_library": "Schannel"}},
		{in: "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 GnuTLS/3.8.3 zlib/1.3", version: "8.5.0", attrs: map[string]string{"tls_backend": "GnuTLS/3.8.3", "ssl_library": "GnuTLS 3.8.3"}},
		{in: "curl 8.9.1 (x86_64-pc-linux-gnu) libcurl/8.9.1 (OpenSSL/3.3.1) rustls-ffi/0.13.0/rustls/0.23.4 zlib/1.3.1", version: "8.9.1",
			attrs: map[string]string{"tls_backend": "rustls-ffi/0.13.0/rustls/0.23.4", "tls_backend_inactive": "OpenSSL/3.3.1", "ssl_library": "rustls-ffi 0.13.0"}},
		{in: "curl 7.29.0 (x86_64-redhat-linux-gnu) libcurl/7.29.0 NSS/3.53.1 zlib/1.2.7 libidn/1.28 libssh2/1.8.0", version: "7.29.0", attrs: map[string]string{"tls_backend": "NSS/3.53.1", "ssl_library": "NSS 3.53.1"}},
		{in: "curl 8.10.0 (x86_64-pc-linux-gnu) libcurl/8.10.0 zlib/1.3", version: "8.10.0"}, // built without TLS
		// Not curl.
		{in: "curl: command not found"},
		{in: "curl\n"},
		{in: "wget 1.21\n"},
		{in: ""},
	})
}

func TestParseGit(t *testing.T) {
	runParserCases(t, parseGit, []parserCase{
		{in: "git version 2.56.0\n", version: "2.56.0"},
		{in: "git version 2.47.3\n", version: "2.47.3"},
		{in: "git version 2.25.1\n", version: "2.25.1"},
		{in: "git version 2.39.5 (Apple Git-154)\n", version: "2.39.5"},
		{in: "git version 2.43.0.windows.1\n", version: "2.43.0"},
		{in: "git version 2.48.0.rc1\n", version: "2.48.0"},
		{in: "xcode-select: note: No developer tools were found, requesting install.\n"},
		{in: "git version\n"},
		{in: ""},
	})
}

func TestParseGnuPG(t *testing.T) {
	runParserCases(t, parseGnuPG, []parserCase{
		{in: "gpg (GnuPG) 2.4.7\nlibgcrypt 1.11.0\nCopyright (C) 2024 g10 Code GmbH\n", version: "2.4.7"},
		{in: "gpg (GnuPG) 2.5.22\nlibgcrypt 1.12.4\n", version: "2.5.22"},
		{in: "gpg (GnuPG) 2.2.40\n", version: "2.2.40"},
		{in: "gpg (GnuPG) 2.0.22\nlibgcrypt 1.5.3\n", version: "2.0.22"},
		{in: "gpg (GnuPG/MacGPG2) 2.2.41\nlibgcrypt 1.8.10\n", version: "2.2.41"},
		{in: "gpg (GnuPG) 1.4.23\n", version: "1.4.23"},
		{in: "gpg: invalid option \"--version\"\n"},
		{in: "gpg (GnuPG)\n"},
		{in: "libgcrypt 1.11.0\n"},
		{in: ""},
	})
}

func TestParseWireGuardTools(t *testing.T) {
	runParserCases(t, parseWireGuardTools, []parserCase{
		{in: "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/\n", version: "1.0.20210914"},
		{in: "wireguard-tools v1.0.20260223 - https://git.zx2c4.com/wireguard-tools/\n", version: "1.0.20260223"},
		{in: "wireguard-tools v1.0.20200513 - https://git.zx2c4.com/wireguard-tools/\n", version: "1.0.20200513"},
		{in: "wireguard-go 0.0.20230223\n"},
		{in: ""},
	})
}

func TestParseOpenVPN(t *testing.T) {
	runParserCases(t, parseOpenVPN, []parserCase{
		{in: "OpenVPN 2.6.14 aarch64-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]\nlibrary versions: OpenSSL 3.5.10 1 Dec 2026, LZO 2.10\nDCO version: N/A\n",
			version: "2.6.14", attrs: map[string]string{"ssl_library": "OpenSSL 3.5.10"}},
		{in: "OpenVPN 2.7.10 aarch64-alpine-linux-musl [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]\nlibrary versions: OpenSSL 3.5.10 1 Dec 2026, LZO 2.10\n",
			version: "2.7.10", attrs: map[string]string{"ssl_library": "OpenSSL 3.5.10"}},
		{in: "OpenVPN 2.4.12 aarch64-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] built on Jun 27 2024\nlibrary versions: OpenSSL 1.1.1f  31 Mar 2020, LZO 2.10\n",
			version: "2.4.12", attrs: map[string]string{"ssl_library": "OpenSSL 1.1.1f"}},
		{in: "OpenVPN 2.6.8 x86_64-pc-linux-gnu [SSL (mbed TLS)] [LZO] [LZ4]\nlibrary versions: mbed TLS 2.28.3, LZO 2.10\n",
			version: "2.6.8", attrs: map[string]string{"ssl_library": "mbed TLS 2.28.3"}},
		{in: "OpenVPN 2.5.11 aarch64-redhat-linux-gnu [SSL (OpenSSL)]\n", version: "2.5.11"},
		{in: "library versions: OpenSSL 3.5.10 1 Dec 2026, LZO 2.10\n"}, // no version line
		{in: "Options error: unrecognized option\n"},
		{in: ""},
	})
}

func TestParseIPsec(t *testing.T) {
	runParserCases(t, parseIPsec, []parserCase{
		// ipsec --version
		{in: "Linux strongSwan U6.0.1/K7.2.12-orbstack-00394-gbecdd6130068\nUniversity of Applied Sciences Rapperswil, Switzerland\n", version: "6.0.1", name: "strongswan"},
		{in: "Linux strongSwan U5.9.13/K6.8.0-45-generic\n", version: "5.9.13", name: "strongswan"},
		{in: "Linux strongSwan U5.8.2/K5.4.0-200-generic\n", version: "5.8.2", name: "strongswan"},
		{in: "Linux Libreswan U3.25/K(no kernel code presently loaded) on 7.2.12-orbstack-00394-gbecdd6130068\n", version: "3.25", name: "libreswan"},
		{in: "Linux Libreswan 4.12 (XFRM) on 5.14.0-427.el9.x86_64\n", version: "4.12", name: "libreswan"},
		// swanctl --version without a running daemon
		{in: "connecting to 'unix:///run/strongswan/charon.vici' failed: No such file or directory\nstrongSwan 6.1.0 swanctl (--version/-V)\nshow version information\nusage:\n", version: "6.1.0", name: "strongswan"},
		{in: "connecting to 'unix:///var/run/charon.vici' failed: No such file or directory\nError: connecting to 'default' URI failed: No such file or directory\nstrongSwan 5.8.2 swanctl\nusage:\n", version: "5.8.2", name: "strongswan"},
		{in: "plugin 'test-vectors': failed to load - test_vectors_plugin_create not found and no plugin file available\nplugin 'ldap': failed to load - ldap_plugin_create not found and no plugin file available\nstrongSwan 6.0.1 swanctl (--version/-V)\n", version: "6.0.1", name: "strongswan"},
		// Not a version.
		{in: "ipsec: unknown command\n"},
		{in: "Linux strongSwan \n"},
		{in: "strongSwan swanctl\n"},
		{in: ""},
	})
}

func TestParseNginx(t *testing.T) {
	both := func(lib string) map[string]string {
		return map[string]string{"flavor": "nginx", "ssl_library": lib, "ssl_library_built": lib}
	}
	runParserCases(t, parseNginx, []parserCase{
		{in: "nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.5.10 1 Dec 2026\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2'\n", version: "1.26.3", attrs: both("OpenSSL 3.5.10")},
		{in: "nginx version: nginx/1.30.8\nbuilt by gcc 15.2.0 (Alpine 15.2.0) \nbuilt with OpenSSL 3.5.10 1 Dec 2026\nTLS SNI support enabled\n", version: "1.30.8", attrs: both("OpenSSL 3.5.10")},
		{in: "nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 1.1.1f  31 Mar 2020\nTLS SNI support enabled\n", version: "1.18.0", attrs: both("OpenSSL 1.1.1f")},
		{in: "nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\n", version: "1.24.0", attrs: both("OpenSSL 3.0.13")},
		{in: "nginx version: nginx/1.18.0 (Ubuntu)\nbuilt with OpenSSL 3.0.2 15 Mar 2022 (running with OpenSSL 3.0.13 30 Jan 2024)\nTLS SNI support enabled\n", version: "1.18.0",
			attrs: map[string]string{"flavor": "nginx", "ssl_library": "OpenSSL 3.0.13", "ssl_library_built": "OpenSSL 3.0.2"}},
		{in: "nginx version: openresty/1.25.3.1\nbuilt with OpenSSL 1.1.1w  11 Sep 2023\n", version: "1.25.3.1",
			attrs: map[string]string{"flavor": "openresty", "ssl_library": "OpenSSL 1.1.1w", "ssl_library_built": "OpenSSL 1.1.1w"}},
		{in: "nginx version: nginx/1.27.2\nbuilt with LibreSSL 3.9.2\n", version: "1.27.2", attrs: both("LibreSSL 3.9.2")},
		{in: "nginx version: nginx/1.25.0\nbuilt by gcc 12.2.0\nconfigure arguments:\n", version: "1.25.0", attrs: map[string]string{"flavor": "nginx"}}, // built without TLS
		{in: "built with OpenSSL 3.0.13 30 Jan 2024\n"},
		{in: "nginx version: nginx/\n"},
		{in: "nginx: [emerg] unknown option\n"},
		{in: ""},
	})
}

func TestParseApache(t *testing.T) {
	runParserCases(t, parseApache, []parserCase{
		{in: "Server version: Apache/2.4.67 (Unix)\nServer built:   Oct  3 2026 17:07:43\n", version: "2.4.67"},
		{in: "Server version: Apache/2.4.71 (Debian)\nServer built:   2026-11-12T08:58:41\n", version: "2.4.71"},
		{in: "Server version: Apache/2.4.58 (Ubuntu)\n", version: "2.4.58"},
		{in: "Server version: Apache/2.4.62 (Rocky Linux)\n", version: "2.4.62"},
		{in: "Server version: Apache/2.4.71 ()\n", version: "2.4.71"},
		{in: "AH00558: apache2: Could not reliably determine the server's fully qualified domain name\nServer version: Apache/2.4.41 (Ubuntu)\n", version: "2.4.41"},
		{in: "Server built:   Oct  3 2026 17:07:43\n"},
		{in: "Server version: Apache\n"},
		{in: ""},
	})
}

func TestParseHAProxy(t *testing.T) {
	both := func(built, running string) map[string]string {
		return map[string]string{"ssl_library": running, "ssl_library_built": built}
	}
	runParserCases(t, parseHAProxy, []parserCase{
		{in: "HAProxy version 3.0.11-1+deb13u5 2026/11/18 - https://haproxy.org/\nStatus: long-term supported branch\nBuilt with OpenSSL version : OpenSSL 3.5.7 1 Jul 2026\nRunning on OpenSSL version : OpenSSL 3.5.10 1 Dec 2026\nOpenSSL library supports TLS extensions : yes\n",
			version: "3.0.11", attrs: both("OpenSSL 3.5.7", "OpenSSL 3.5.10")},
		{in: "HAProxy version 3.4.9-ab5581f 2026/11/26 - https://haproxy.org/\nBuilt with SSL library version : OpenSSL 3.5.9 29 Sep 2026\nRunning on SSL library version : OpenSSL 3.5.10 1 Dec 2026\nSSL library supports TLS extensions : yes\n",
			version: "3.4.9", attrs: both("OpenSSL 3.5.9", "OpenSSL 3.5.10")},
		{in: "HA-Proxy version 2.0.33-0ubuntu0.1 2023/10/31 - https://haproxy.org/\nBuilt with OpenSSL version : OpenSSL 1.1.1f  31 Mar 2020\nRunning on OpenSSL version : OpenSSL 1.1.1f  31 Mar 2020\n",
			version: "2.0.33", attrs: both("OpenSSL 1.1.1f", "OpenSSL 1.1.1f")},
		{in: "HA-Proxy version 1.5.18 2016/05/10\nCopyright 2000-2016 Willy Tarreau <willy@haproxy.org>\n\nBuilt with OpenSSL version : OpenSSL 1.0.2k-fips  26 Jan 2017\nRunning on OpenSSL version : OpenSSL 1.0.2k-fips  26 Jan 2017\n",
			version: "1.5.18", attrs: both("OpenSSL 1.0.2k", "OpenSSL 1.0.2k")},
		{in: "HAProxy version 2.8.14-c23fe91 2025/01/29 - https://haproxy.org/\nBuilt with OpenSSL version : OpenSSL 3.5.9 29 Sep 2026\n",
			version: "2.8.14", attrs: both("OpenSSL 3.5.9", "OpenSSL 3.5.9")},
		{in: "HAProxy version 2.9-dev5 2023/09/01 - https://haproxy.org/\nBuilt without OpenSSL support (USE_OPENSSL not set)\n", version: "2.9"},
		{in: "Built with OpenSSL version : OpenSSL 3.5.9 29 Sep 2026\n"},
		{in: "HAProxy version\n"},
		{in: "Proxy version 1.0\n"},
		{in: ""},
	})
}

func TestParsePython(t *testing.T) {
	runParserCases(t, parsePython, []parserCase{
		{in: "Python 3.15.2\n", version: "3.15.2"},
		{in: "Python 3.7.16\n", version: "3.7.16"},
		{in: "Python 3.13.0rc2\n", version: "3.13.0rc2"},
		{in: "Python 3.12.3+\n", version: "3.12.3"},
		{in: "Python 2.7.18\n", version: "2.7.18"},
		{in: "pyenv: python3: command not found\n"},
		{in: "Python\n"},
		{in: ""},
	})
}

func TestParseJava(t *testing.T) {
	java := func(flavor, major, minor string) map[string]string {
		m := map[string]string{"flavor": flavor, "version_major": major}
		if minor != "" {
			m["version_minor"] = minor
		}
		return m
	}
	runParserCases(t, parseJava, []parserCase{
		{in: "openjdk version \"27\" 2026-09-15\nOpenJDK Runtime Environment Temurin-27+35 (build 27+35)\nOpenJDK 64-Bit Server VM Temurin-27+35 (build 27+35, mixed mode, sharing)\n", version: "27", attrs: java("openjdk", "27", "")},
		{in: "openjdk version \"21.0.13.1\" 2026-11-17\nOpenJDK Runtime Environment (build 21.0.13.1+2-1-deb13u1-Debian)\n", version: "21.0.13.1", attrs: java("openjdk", "21", "0")},
		{in: "openjdk version \"17.0.21.1\" 2026-11-17 LTS\nOpenJDK Runtime Environment (Red_Hat-17.0.21.1.2-2) (build 17.0.21.1+2-LTS)\n", version: "17.0.21.1", attrs: java("openjdk", "17", "0")},
		{in: "openjdk version \"11.0.27\" 2025-04-15\n", version: "11.0.27", attrs: java("openjdk", "11", "0")},
		{in: "openjdk version \"1.8.0_514\"\nOpenJDK Runtime Environment (build 1.8.0_514-b01)\nOpenJDK 64-Bit Server VM (build 25.514-b01, mixed mode)\n", version: "1.8.0_514", attrs: java("openjdk", "8", "0")},
		{in: "java version \"1.8.0_391\"\nJava(TM) SE Runtime Environment (build 1.8.0_391-b13)\n", version: "1.8.0_391", attrs: java("java", "8", "0")},
		{in: "java version \"21.0.2\" 2024-01-16 LTS\nJava(TM) SE Runtime Environment (build 21.0.2+13-LTS-58)\n", version: "21.0.2", attrs: java("java", "21", "0")},
		{in: "openjdk version \"28-ea\" 2027-03-16\n", version: "28-ea", attrs: java("openjdk", "28", "")},
		{in: "Picked up JAVA_TOOL_OPTIONS: -Dfile.encoding=UTF-8\nopenjdk version \"17.0.9\" 2023-10-17\n", version: "17.0.9", attrs: java("openjdk", "17", "0")},
		{in: "The operation couldn’t be completed. Unable to locate a Java Runtime.\nPlease visit http://www.java.com for information on installing Java.\n"},
		{in: "openjdk version \"\n"},
		{in: "openjdk version \"abc\"\n"},
		{in: "openjdk version \"17.0.9 2023\"\n"},
		{in: ""},
	})
}

func TestParseGo(t *testing.T) {
	runParserCases(t, parseGo, []parserCase{
		{in: "go version go1.27.3 darwin/arm64\n", version: "1.27.3"},
		{in: "go version go1.13.8 linux/arm64\n", version: "1.13.8"},
		{in: "go version go1.27.4 (Red Hat 1.27.4-1.el9_9) linux/arm64\n", version: "1.27.4"},
		{in: "go version go1.27.4-X:nodwarf5 linux/arm64\n", version: "1.27.4"},
		{in: "go version go1.25rc1 linux/amd64\n", version: "1.25rc1"},
		{in: "go version devel go1.28-8a1f2c3 Tue Dec 1 10:00:00 2026 +0000 linux/amd64\n", version: "1.28"},
		{in: "go version gopher linux/amd64\n"},
		{in: "go: unknown command\n"},
		{in: ""},
	})
}

// Every parser must cope with whatever a wrapper or a broken install prints.
func TestParsersRejectGarbage(t *testing.T) {
	garbage := []string{
		"", "\n", "\x00", "\xff\xfe\xfd", "\x1b[31m\x1b[0m", "Segmentation fault (core dumped)",
		"version", "version \"", " version \"\"", "/", "v", "go version ", "nginx version: ", "Server version: ",
		"OpenVPN ", "gpg (", "curl ", "Python ", "HAProxy version ", "strongSwan ", "Libreswan U",
	}
	for name, parse := range allParsers() {
		for _, in := range garbage {
			if f, ok := parse(in); ok {
				t.Errorf("%s accepted %q as version %q", name, in, f.version)
			}
		}
	}
}

func allParsers() map[string]func(string) (found, bool) {
	out := map[string]func(string) (found, bool){}
	for _, p := range probes() {
		out[p.name] = p.parse
	}
	return out
}

func TestProbeTableIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range probes() {
		if p.name == "" || p.parse == nil || len(p.queries) == 0 {
			t.Errorf("incomplete probe %+v", p.name)
		}
		if seen[p.name] {
			t.Errorf("duplicate probe %q", p.name)
		}
		seen[p.name] = true
		for _, q := range p.queries {
			if q.bin == "" || len(q.args) == 0 {
				t.Errorf("%s: incomplete query %+v", p.name, q)
			}
		}
	}
}
