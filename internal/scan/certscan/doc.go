// Package certscan finds X.509 certificates in files on disk.
//
// The scanner is registered as "certs". It is read-only and opens no network
// connection. It reads certificates only: private keys are never decoded or
// parsed and no asset is emitted for them.
//
// # Where it looks
//
// Every entry of scan.Options.Paths, which may be a file or a directory. A
// file named there is read whatever it is called. A leading "~/" is
// expanded.
//
// When scan.Options.System is set, also these locations (through Env.Path),
// where they exist:
//
//	/etc/letsencrypt/live                            certbot
//	/etc/ssl/private                                 file names only, see below
//	/etc/nginx, /usr/local/etc/nginx, /opt/homebrew/etc/nginx
//	/etc/apache2, /etc/httpd
//	/etc/caddy, /var/lib/caddy/.local/share/caddy/certificates
//	/etc/haproxy
//	/etc/pki/tls/certs                               without the CA bundles
//	/etc/kubernetes/pki
//
// The system trust store is not scanned: /etc/ssl/certs is not a location,
// is not entered when a directory search comes across it, and files named
// ca-bundle.crt, ca-bundle.trust.crt, ca-certificates.crt or
// tls-ca-bundle.pem are left out of the system locations. A user who gives
// the trust store as a path gets it scanned.
//
// The scanner is skipped when no paths are given and either Options.System
// is off or none of the locations exists.
//
// # How it searches
//
// Directories are searched recursively, at most 8 levels below the root and
// at most 20,000 files per scan. Directories named .git, node_modules and
// vendor are not entered. Symbolic links to files are followed (certbot's
// live directory consists of them); links to directories are not. A file
// reached twice is reported once, under the first path.
//
// A file is read when
//
//   - its extension is .pem, .crt, .cer, .der or .cert (any case) and it is
//     at most 4 MiB; or
//   - it has another name, is at most 128 KiB, and turns out to contain a
//     "-----BEGIN CERTIFICATE-----" line (also X509 CERTIFICATE and TRUSTED
//     CERTIFICATE). This finds chains named "server.chain" or
//     "haproxy.bundle". It is not done in /etc/ssl/private.
//
// Files with the usual private key names are not opened at all: *.key,
// privkey*, key.pem, *-key.pem, *_key.pem, *.key.pem. In any other file,
// PEM blocks that are not certificates are skipped by their BEGIN and END
// lines without being decoded. DER is recognised only in files with one of
// the extensions above.
//
// Not read: PKCS#12 and Java keystores (.p12, .pfx, .jks), PKCS#7 bundles
// (.p7b), certificates embedded in other formats (kubeconfig, YAML, JSON).
//
// Result.Partial is set, with counts, when a file or directory could not be
// read (permission), a given path does not exist, a certificate-named file
// is over 4 MiB, a CERTIFICATE block does not hold a certificate, or a
// search bound was reached.
//
// # Asset: certificate
//
// One model.KindCertificate asset per certificate, in file order, built by
// x509util.CertificateAsset (or x509util.UnparsedAsset for a certificate
// that crypto/x509 refuses, such as one with a brainpool key; such an asset
// has the parse_error attr). See package x509util for Name, Usage, the two
// Algorithms (x509-key with Role key, x509-sig with Role signature) and the
// attrs subject, issuer, serial, not_before, not_after, days_left, is_ca,
// self_signed, sha256, spki_sha256, san_count, key_usage, ext_key_usage,
// key_oid, sig_oid, sig_key_bits, sig_by, sig_by_bits, sig_by_sha256 and
// parse_error. This scanner attaches no other algorithms.
//
// Scanner is "certs". Location.Path is the file as the user would write it
// (Env.Display: "~" for the home directory). Location.Detail is
// "certificate N of M" in a file with several certificates and empty in a
// file with one. Location.Line is not set. The ID covers the certificate's
// fingerprint, the path and the position in the file: the same certificate
// in two files, as in certbot's cert.pem and fullchain.pem, is two assets
// with the same sha256 attr.
//
// sig_by, sig_by_bits and sig_by_sha256 are linked among the certificates of
// one file only. A leaf in a file of its own has no sig_by (unless it is
// self-signed); sig_key_bits is then the only statement about its issuer's
// key size.
//
// This scanner adds these attrs:
//
//	file                 The file, equal to Location.Path. Always present.
//	                     e.g. "/etc/letsencrypt/live/example.org/fullchain.pem",
//	                     "~/certs/server.crt"
//	format               "pem" or "der". Always present.
//	bundle_index         Position of the certificate in its file, from 1,
//	                     decimal. Always present. In a server's chain file
//	                     "1" is by convention the leaf. e.g. "1"
//	bundle_size          Number of certificates in the file, decimal. Always
//	                     present. A large value (dozens or more) means the
//	                     file is a trust bundle, not a server's chain.
//	                     e.g. "2", "140"
//	origin               "path" when found under one of Options.Paths,
//	                     "system" when found in a well-known location.
//	                     Always present.
//	private_key_in_file  Set when the same file also has PEM private key
//	                     blocks: their labels, comma separated, in order of
//	                     first appearance, as written after "BEGIN ".
//	                     Absent otherwise, and always absent for DER.
//	                     e.g. "PRIVATE KEY", "RSA PRIVATE KEY",
//	                     "ENCRYPTED PRIVATE KEY", "EC PRIVATE KEY"
package certscan
