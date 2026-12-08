package sysscan

import "strings"

// This file holds one parser per program. Each takes everything the version
// command printed (standard output, then standard error) and returns the
// version with the line it was read from. The example lines in the comments
// are real output; more are in testdata and in the tests.

// at builds a found from the line a version was read on and the word that
// holds the version.
func at(line, word string) (found, bool) {
	v := versionOf(word)
	if v == "" {
		return found{}, false
	}
	return found{version: v, raw: line}, true
}

// firstField returns the first whitespace-separated word of s.
func firstField(s string) string {
	if fields := strings.Fields(s); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// parseBareVersion reads output whose first line starts with the version and
// nothing else in front of it:
//
//	v1.3.2                                               age --version
//	1.104.2                                              tailscale version
//	v2.11.7 h1:yj0Y4fYZGPkSvibBJ1sTWE33xC0fxztVyXEW5iIdUT4=   caddy version
//	v26.12.1                                             node --version
func parseBareVersion(text string) (found, bool) {
	line := firstLine(text)
	return at(line, firstField(line))
}

// parseGnuTLS reads `gnutls-cli --version`: "gnutls-cli 3.8.13".
func parseGnuTLS(text string) (found, bool) {
	line := firstLine(text)
	rest, ok := strings.CutPrefix(line, "gnutls-cli ")
	if !ok {
		return found{}, false
	}
	return at(line, firstField(rest))
}

// curlTLSBackends are the names curl's TLS backends give themselves in the
// version line (lib/vtls), lowercased. Listing them is how a TLS library is
// told apart from the other libraries on that line.
func curlTLSBackends() []string {
	return []string{
		"openssl", "libressl", "boringssl", "aws-lc", "quictls", "gnutls",
		"wolfssl", "mbedtls", "schannel", "securetransport", "secure-transport",
		"rustls-ffi", "rustls", "bearssl", "nss", "amissl", "gskit",
	}
}

func isCurlTLSBackend(token string) bool {
	name, _, _ := strings.Cut(strings.ToLower(token), "/")
	for _, known := range curlTLSBackends() {
		if name == known {
			return true
		}
	}
	return false
}

// parseCurl reads the first line of `curl -V`:
//
//	curl 8.14.1 (aarch64-unknown-linux-gnu) libcurl/8.14.1 OpenSSL/3.5.10 zlib/1.3.1 ...
//	curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 ...
//
// The words after libcurl are the libraries it is linked with. A build with
// several TLS backends prints all of them and puts the ones that are not
// selected in parentheses (multissl_version in lib/vtls/vtls.c), so
// LibreSSL is the active backend in the second example.
func parseCurl(text string) (found, bool) {
	line := firstLine(text)
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "curl" {
		return found{}, false
	}
	f, ok := at(line, fields[1])
	if !ok {
		return found{}, false
	}
	var active, inactive []string
	for _, word := range fields[2:] {
		inner := strings.TrimSuffix(strings.TrimPrefix(word, "("), ")")
		switch {
		case !isCurlTLSBackend(inner) || !isName(inner):
		case inner != word:
			inactive = appendUnique(inactive, inner)
		default:
			active = appendUnique(active, inner)
		}
	}
	f.set("tls_backend", strings.Join(active, ", "))
	f.set("tls_backend_inactive", strings.Join(inactive, ", "))
	if len(active) > 0 {
		f.set("ssl_library", sslLibrarySlash(active[0]))
	}
	return f, true
}

// parseGit reads `git --version`:
//
//	git version 2.47.3
//	git version 2.39.5 (Apple Git-154)
//	git version 2.43.0.windows.1
func parseGit(text string) (found, bool) {
	line := firstLine(text)
	rest, ok := strings.CutPrefix(line, "git version ")
	if !ok {
		return found{}, false
	}
	return at(line, firstField(rest))
}

// parseGnuPG reads the first line of `gpg --version`:
//
//	gpg (GnuPG) 2.4.7
//	gpg (GnuPG/MacGPG2) 2.2.41
//
// Nothing else is taken here; the gpg scanner reports keys and preferences.
func parseGnuPG(text string) (found, bool) {
	line := firstLine(text)
	if !strings.HasPrefix(line, "gpg (") {
		return found{}, false
	}
	_, rest, ok := strings.Cut(line, ") ")
	if !ok {
		return found{}, false
	}
	return at(line, firstField(rest))
}

// parseWireGuardTools reads `wg --version`:
//
//	wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/
func parseWireGuardTools(text string) (found, bool) {
	line := firstLine(text)
	rest, ok := strings.CutPrefix(line, "wireguard-tools ")
	if !ok {
		return found{}, false
	}
	return at(line, firstField(rest))
}

// parseOpenVPN reads `openvpn --version` (which exits 1 before 2.5):
//
//	OpenVPN 2.6.14 aarch64-unknown-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] ...
//	library versions: OpenSSL 3.5.10 1 Dec 2026, LZO 2.10
func parseOpenVPN(text string) (found, bool) {
	lines := splitLines(text)
	var f found
	var ok bool
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if rest, is := strings.CutPrefix(line, "OpenVPN "); is && !ok {
			f, ok = at(line, firstField(rest))
		}
		if rest, is := strings.CutPrefix(line, "library versions: "); is && ok {
			library, _, _ := strings.Cut(rest, ",")
			f.set("ssl_library", sslLibrary(library))
		}
	}
	return f, ok
}

// parseIPsec reads `ipsec --version` and `swanctl --version`. The ipsec
// command belongs to strongSwan or to Libreswan depending on the system, and
// swanctl prints its version inside an error when no daemon is running:
//
//	Linux strongSwan U6.0.1/K6.12.48+deb13-amd64      ipsec, U = userland, K = kernel
//	strongSwan 6.1.0 swanctl (--version/-V)           swanctl 6.x
//	strongSwan 5.8.2 swanctl                          swanctl 5.x
//	Linux Libreswan 4.12 (XFRM) on 5.14.0-427.el9     ipsec on RHEL
func parseIPsec(text string) (found, bool) {
	products := []struct{ marker, name string }{
		{"strongSwan ", "strongswan"},
		{"Libreswan ", "libreswan"},
	}
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		for _, p := range products {
			_, rest, ok := strings.Cut(line, p.marker)
			if !ok {
				continue
			}
			if f, ok := at(line, strings.TrimPrefix(firstField(rest), "U")); ok {
				f.name = p.name
				return f, true
			}
		}
	}
	return found{}, false
}

// parseNginx reads `nginx -V`, which goes to standard error:
//
//	nginx version: nginx/1.24.0 (Ubuntu)
//	built with OpenSSL 3.0.2 15 Mar 2022 (running with OpenSSL 3.0.13 30 Jan 2024)
//
// "running with" appears only when the library loaded at run time differs
// from the one nginx was compiled against. Forks keep the format and change
// the product: "nginx version: openresty/1.25.3.1".
func parseNginx(text string) (found, bool) {
	var f found
	var ok bool
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		if rest, is := strings.CutPrefix(line, "nginx version: "); is && !ok {
			product, version, _ := strings.Cut(rest, "/")
			if f, ok = at(line, firstField(version)); ok && isName(product) {
				f.set("flavor", strings.ToLower(product))
			}
		}
		if rest, is := strings.CutPrefix(line, "built with "); is && ok {
			built, running, _ := strings.Cut(rest, "(running with ")
			setLibraries(&f, sslLibrary(built), sslLibrary(running))
		}
	}
	return f, ok
}

// setLibraries records the TLS library a server was compiled against and the
// one it loads. ssl_library is the one in use.
func setLibraries(f *found, built, running string) {
	f.set("ssl_library_built", built)
	if running == "" {
		running = built
	}
	f.set("ssl_library", running)
}

// parseApache reads `apache2 -v` or `httpd -v`:
//
//	Server version: Apache/2.4.58 (Ubuntu)
func parseApache(text string) (found, bool) {
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "Server version: ")
		if !ok {
			continue
		}
		_, version, _ := strings.Cut(rest, "/")
		return at(line, firstField(version))
	}
	return found{}, false
}

// parseHAProxy reads `haproxy -vv`:
//
//	HAProxy version 3.0.11-1+deb13u5 2026/11/18 - https://haproxy.org/
//	HA-Proxy version 2.0.33-0ubuntu0.1 2023/10/31 - https://haproxy.org/     (before 2.4)
//	Built with OpenSSL version : OpenSSL 3.0.13 30 Jan 2024
//	Running on OpenSSL version : OpenSSL 3.0.13 30 Jan 2024
//	Built with SSL library version : OpenSSL 3.5.9 29 Sep 2026               (3.2 and later)
//	Running on SSL library version : OpenSSL 3.5.10 1 Dec 2026
func parseHAProxy(text string) (found, bool) {
	lines := splitLines(text)
	first := firstLine(text)
	_, rest, ok := strings.Cut(first, "Proxy version ")
	if !ok || !strings.HasPrefix(first, "HA") {
		return found{}, false
	}
	f, ok := at(first, firstField(rest))
	if !ok {
		return found{}, false
	}
	var built, running string
	for _, line := range lines {
		key, value, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Built with OpenSSL version", "Built with SSL library version":
			built = sslLibrary(value)
		case "Running on OpenSSL version", "Running on SSL library version":
			running = sslLibrary(value)
		}
	}
	if built != "" || running != "" {
		setLibraries(&f, built, running)
	}
	return f, true
}

// parsePython reads `python3 --version`: "Python 3.13.5".
func parsePython(text string) (found, bool) {
	line := firstLine(text)
	rest, ok := strings.CutPrefix(line, "Python ")
	if !ok {
		return found{}, false
	}
	return at(line, firstField(rest))
}

// parseJava reads `java -version`, which goes to standard error:
//
//	openjdk version "21.0.13.1" 2026-11-17
//	openjdk version "17.0.21.1" 2026-11-17 LTS
//	java version "1.8.0_391"
//
// The version is the quoted string as printed. Before JDK 9 it was written
// "1.<feature>.<interim>_<update>" (JEP 223 changed the scheme), so for a
// version that starts with "1." the feature release, 8 in the example, is
// reported as version_major.
func parseJava(text string) (found, bool) {
	for _, line := range splitLines(text) {
		line = strings.TrimSpace(line)
		flavor, rest, ok := strings.Cut(line, ` version "`)
		if !ok {
			continue
		}
		version, _, ok := strings.Cut(rest, `"`)
		if !ok || !isName(version) || versionPrefix(version) == "" {
			continue
		}
		f := found{version: version, raw: line}
		major, minor := majorMinor(strings.TrimPrefix(version, "1."))
		f.set("version_major", major)
		f.set("version_minor", minor)
		if isName(flavor) {
			f.set("flavor", strings.ToLower(flavor))
		}
		return f, true
	}
	return found{}, false
}

// parseGo reads `go version`:
//
//	go version go1.27.3 darwin/arm64
//	go version go1.27.4 (Red Hat 1.27.4-1.el9_9) linux/arm64
//	go version go1.27.4-X:nodwarf5 linux/arm64
//	go version devel go1.28-8a1f2c3 Tue Dec 1 10:00:00 2026 +0000 linux/amd64
func parseGo(text string) (found, bool) {
	line := firstLine(text)
	rest, ok := strings.CutPrefix(line, "go version ")
	if !ok {
		return found{}, false
	}
	for _, word := range strings.Fields(rest) {
		if number, ok := strings.CutPrefix(word, "go"); ok {
			if f, ok := at(line, number); ok {
				return f, true
			}
		}
	}
	return found{}, false
}
