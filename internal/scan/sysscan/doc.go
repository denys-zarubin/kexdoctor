// Package sysscan is the "system" scanner: the capability inventory. It
// reports which cryptographic software is installed, in which version, and
// what it is able to do, so that rules can tell "not configured" apart from
// "not possible until this is upgraded".
//
// The scanner records facts only. It runs each program's own version or list
// command, reads /etc/os-release, and never changes anything. It does not
// open network connections.
//
// # How it works
//
// Programs are run through scan.Env.Exec and only when Exec.LookPath finds
// them. Every command gets a timeout of 5 seconds (less if Options.Timeout is
// shorter). A program that fails, hangs or prints something unexpected never
// fails the scan: it is left out and named in Result.Partial, for example
//
//	nginx: `nginx -V` printed nothing recognised; hardware keys: `ykman info` timed out
//
// A program that is installed but whose version cannot be read produces no
// asset. Result.Skipped is set only when nothing at all was found.
//
// Output is treated as untrusted. Only the first 256 KiB of a stream and
// 4000 lines are looked at, every stored value is reduced to one line of
// printable characters of at most 256 bytes, and anything that should be an
// identifier (an algorithm, a TLS group, a policy name) is dropped unless it
// consists of letters, digits and "-_./+@:" and is at most 64 bytes long.
//
// Options.System = false keeps the scanner away from files outside the home
// directory: /etc/os-release and /etc/crypto-policies are then not read, and
// the "os" asset carries only what uname and sw_vers report. Programs are
// still queried.
//
// On macOS, /usr/bin/git and /usr/bin/python3 are stubs that open an
// "install developer tools" dialog when the tools are missing. They are run
// only if `xcode-select -p` succeeds. /usr/bin/java without a Java runtime is
// treated as not installed.
//
// Assets are emitted in a fixed order: os, openssh-client, openssh-server,
// openssl, the other programs in the order of the table below, hardware keys.
//
// # Asset kind "software" (model.KindSoftware), one per installed program
//
// Fields common to every software asset:
//
//	Asset.Name       the identifier from the table below, e.g. "openssh-client"
//	Asset.Usage      model.UsageNone
//	Asset.Location   Path = the executable, with the home directory shown as "~"
//	Asset.ID         from the identifier and the executable's path; it does not
//	                 change when the program is upgraded in place
//
// Attrs common to every software asset (the "os" asset differs, see below):
//
//	name           same as Asset.Name                               "openssh-client"
//	version        normalized upstream version, see "Versions"      "10.5p1"
//	version_major  first numeric component of version               "10"
//	version_minor  second numeric component; absent if there is none "5"
//	path           same as Location.Path                            "/usr/bin/ssh"
//	raw            the output line the version was read from        "OpenSSH_10.5p1, LibreSSL 3.3.6"
//
// Programs, their identifiers, the commands run, and their extra Attrs:
//
//	openssh-client   ssh -V; ssh -Q kex, key, sig, cipher, mac
//	    ssl_library   see "ssl_library"; "none" when built "without OpenSSL"
//	    vendor_patch  distribution patch level printed after the version;
//	                  absent on upstream builds          "Ubuntu-3ubuntu13.20"
//	    Algorithms    see "Algorithms"
//
//	openssh-server   sshd -V, with sshd looked up on PATH, then /usr/sbin/sshd,
//	                 /usr/local/sbin/sshd, /opt/homebrew/sbin/sshd
//	    ssl_library, vendor_patch  as for the client
//	    version_source  "sshd -V" when sshd printed its version (OpenSSH 9.2
//	                  and later have -V; older ones reject it but print the
//	                  version with their usage text, which is also read), or
//	                  "openssh-client" when sshd printed nothing usable and
//	                  version, raw, ssl_library and vendor_patch were copied
//	                  from the client, which ships from the same source package
//	    No Algorithms: what the server offers is its configuration, which the
//	    ssh scanner reports.
//
//	openssl          openssl version; openssl list -kem-algorithms,
//	                 -signature-algorithms, -tls-groups
//	    flavor         "openssl", "libressl", "boringssl" or "aws-lc"
//	    ssl_library    the library the command loaded: taken from
//	                   "(Library: ...)" when printed (OpenSSL 3 and later),
//	                   otherwise the command's own name and version
//	    kem_list, signature_list, tls_group_list
//	                   "listed" when the list command printed algorithms,
//	                   "unavailable" when it could not be asked (LibreSSL and
//	                   OpenSSL 1.x have no `list` of this kind; -tls-groups
//	                   is missing from OpenSSL 3.0 and 3.1 and present in
//	                   3.5). With "unavailable", the absence of an algorithm
//	                   means nothing.
//	    providers      providers that implement the listed algorithms, sorted,
//	                   comma-separated                     "default", "default, fips"
//	    Algorithms     see "Algorithms"
//
//	gnutls           gnutls-cli --version
//	curl             curl -V
//	    tls_backend           active TLS backends as curl prints them,
//	                          comma-separated               "OpenSSL/3.5.10"
//	    tls_backend_inactive  backends compiled in but not selected (curl
//	                          prints them in parentheses)   "SecureTransport"
//	    ssl_library           the first active backend
//	git              git --version
//	gnupg            gpg --version, else gpg2 --version. First line only; keys
//	                 and preferences are the gpg scanner's.
//	age              age --version
//	wireguard-tools  wg --version
//	tailscale        tailscale version (first line: the client's version)
//	openvpn          openvpn --version
//	    ssl_library  from the "library versions:" line
//	strongswan       ipsec --version, else swanctl --version
//	libreswan        emitted instead of strongswan when `ipsec --version`
//	                 identifies itself as Libreswan (Red Hat-family systems)
//	nginx            nginx -V
//	    flavor             product in the version line  "nginx", "openresty"
//	    ssl_library        the library in use: "running with" when printed,
//	                       else "built with"
//	    ssl_library_built  the library nginx was compiled against
//	apache           apache2 -v, else httpd -v
//	caddy            caddy version
//	haproxy          haproxy -vv
//	    ssl_library        from "Running on OpenSSL version" / "Running on SSL
//	                       library version"
//	    ssl_library_built  from "Built with OpenSSL version" / "Built with SSL
//	                       library version"
//	nodejs           node --version; node -p process.versions.openssl
//	    ssl_library  "OpenSSL <version>" as Node reports the library it bundles
//	                 or links
//	python           python3 --version; python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"
//	    ssl_library  the library behind Python's ssl module
//	java             java -version
//	    flavor         first word of the version line        "openjdk", "java"
//	    version        the quoted version string, unmodified "21.0.13.1", "1.8.0_391"
//	    version_major  the feature release: 21 for "21.0.13.1", and 8 for
//	                   "1.8.0_391" (versions before JDK 9 start with "1.")
//	    version_minor  the component after the feature release
//	go               go version
//
// # Versions
//
// version is the upstream version number without packaging: dotted decimal
// numbers, optionally followed directly by lowercase letters and digits.
// Examples of what is printed and what is stored:
//
//	OpenSSH_9.6p1 Ubuntu-3ubuntu13.20      9.6p1
//	OpenSSL 1.0.2k-fips  26 Jan 2017       1.0.2k
//	HAProxy version 3.0.11-1+deb13u5       3.0.11
//	go1.27.4-X:nodwarf5                    1.27.4
//	git version 2.43.0.windows.1           2.43.0
//	wireguard-tools v1.0.20210914          1.0.20210914
//	Linux strongSwan U6.0.1/K6.12.48       6.0.1
//
// Distributions backport fixes without changing this number. The full line is
// in raw, and OpenSSH's patch level is in vendor_patch.
//
// # ssl_library
//
// Every program that reports the TLS library it uses gets ssl_library in one
// form: "<Name> <version>" separated by a single space, with the version
// normalized as above, or the name alone when no version is printed.
//
//	OpenSSL 3.5.10    LibreSSL 3.3.6    OpenSSL 1.1.1w    mbed TLS 2.28.3    BoringSSL
//
// ssl_library is the library in use at run time where the program tells the
// difference (nginx, haproxy, openssl); ssl_library_built is the compile-time
// one. A program can bundle its own copy: Node.js on a system with OpenSSL 4
// may report OpenSSL 3.5.
//
// # Algorithms
//
// Capability algorithms all have Role model.RoleSupported and Bits 0. Raw is
// the name exactly as the program prints it. Order is the program's listing
// order and is not a preference order.
//
// openssh-client:
//
//	Scheme ssh-kex     from `ssh -Q kex`     "mlkem768x25519-sha256", "curve25519-sha256"
//	Scheme ssh-key     from `ssh -Q key`     "ssh-ed25519", "ecdsa-sha2-nistp256",
//	                                         "ssh-ed25519-cert-v01@openssh.com"
//	Scheme ssh-sig     from `ssh -Q sig`     "rsa-sha2-512", "ssh-ed25519"
//	                   (absent before OpenSSH 7.9, which has no such query)
//	Scheme ssh-cipher  from `ssh -Q cipher`  "chacha20-poly1305@openssh.com"
//	Scheme ssh-mac     from `ssh -Q mac`     "hmac-sha2-256-etm@openssh.com"
//
// These are what the binary was compiled with, not what it will offer; a
// system policy or configuration may disable some.
//
// openssl:
//
//	Scheme generic    from `openssl list -kem-algorithms` and
//	                  `openssl list -signature-algorithms`, merged without
//	                  duplicates, KEMs first.
//	Scheme tls-group  from `openssl list -tls-groups`  "X25519MLKEM768", "secp256r1", "x25519"
//
// For the generic scheme, OpenSSL prints either one name or a brace group of
// object identifiers and aliases. One name is kept per line: the first alias
// that is neither a dotted OID nor an "id-..." identifier. Typical values:
//
//	KEMs:        RSA  EC  X25519  X448  ML-KEM-512  ML-KEM-768  ML-KEM-1024
//	             X25519MLKEM768  SecP256r1MLKEM768  SecP384r1MLKEM1024
//	Signatures:  RSA  DSA  ED25519  ED448  ECDSA  ML-DSA-44  ML-DSA-65  ML-DSA-87
//	             SLH-DSA-SHA2-128s  RSA-SHA2-256  ECDSA-SHA2-384  HMAC  CMAC
//
// The spelling is OpenSSL's ("ED25519", not "Ed25519"). The signature list
// includes digest-specific entries and the MACs that OpenSSL implements
// through the same interface. OpenSSL 3.0 to 3.4 without an extra provider
// lists RSA as its only KEM.
//
// # The "os" asset
//
// One software asset named "os" describes the operating system. Its ID is
// constant. Location.Path is "/etc/os-release" (or "/usr/lib/os-release")
// when that file was read; otherwise Location.Detail names the command.
//
//	name            "os"
//	id              os-release ID, lowercase; "macos" on macOS  "ubuntu", "rocky", "debian"
//	id_like         os-release ID_LIKE, lowercase, space-separated  "rhel centos fedora"
//	version         os-release VERSION_ID; ProductVersion on macOS  "24.04", "9.9", "27.2"
//	version_major, version_minor   numeric components of version  "24", "04"
//	pretty_name     os-release PRETTY_NAME; "<ProductName> <ProductVersion>"
//	                on macOS                                    "Ubuntu 24.04.5 LTS"
//	build           macOS BuildVersion                          "26B123"
//	source          where id and version came from: "/etc/os-release",
//	                "/usr/lib/os-release" or "sw_vers"
//	kernel          output of `uname -sr`                       "Linux 6.8.0-45-generic"
//	kernel_name     first word of kernel                        "Linux", "Darwin"
//	kernel_release  the rest                                    "6.8.0-45-generic"
//	raw             same as kernel
//	crypto_policy   Red Hat-family system-wide crypto policy
//	                (crypto-policies(7)), with subpolicies      "DEFAULT", "FIPS", "DEFAULT:SHA1"
//	crypto_policy_source  "update-crypto-policies --show", or the file read
//	                when that command is not installed:
//	                "/etc/crypto-policies/state/current", then
//	                "/etc/crypto-policies/config"
//
// Any attribute is absent when the system does not provide it. The asset has
// no path attribute and no Algorithms.
//
// # Asset kind "hardware-key" (model.KindHardwareKey)
//
// One asset per connected YubiKey, found with `ykman info` when ykman is
// installed. If several are connected, `ykman info` refuses to choose and
// `ykman list` is read instead, which gives fewer attributes. Nothing that
// waits for a touch or a PIN is run (`ykman piv info`, `ykman fido ...`,
// `ykman openpgp ...` are not used), so the keys stored on the device are
// not listed here.
//
// The serial number is never recorded, logged or used in the ID. Two
// identical devices are told apart by their position in ykman's list.
//
//	Asset.Name      the model                            "YubiKey 5C NFC"
//	Asset.Usage     model.UsageAuthentication
//	Asset.Location  Detail = "reported by ykman info" or "reported by ykman list"
//	Asset.ID        from vendor, model, firmware and list position
//
//	vendor          "Yubico"
//	model           ykman's "Device type"                "YubiKey 5C NFC", "Security Key NFC"
//	firmware        firmware version                     "5.7.1"
//	firmware_major, firmware_minor                       "5", "7"
//	form_factor     ykman's "Form factor"                "Keychain (USB-C)"
//	interfaces      enabled USB interfaces, comma-separated  "OTP, FIDO, CCID"
//	nfc             "enabled", "disabled" or "restricted"; absent without NFC
//	applications    applications enabled over USB or NFC, comma-separated
//	                "Yubico OTP, FIDO U2F, FIDO2, OATH, PIV, OpenPGP, YubiHSM Auth"
//	source          "ykman info" or "ykman list"
//
// With source "ykman list" only model, firmware and interfaces are known.
// firmware is absent when ykman cannot determine it. Hardware-key assets have
// no Algorithms: which algorithms a device supports follows from its model
// and firmware, and deciding that is a rule's job.
package sysscan
