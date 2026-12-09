// Package codescan implements the "code" scanner: it finds places in source
// code, scripts and configuration files that name or generate an algorithm a
// cryptographic migration has to revisit.
//
// # What it is and is not
//
// The scanner is a heuristic inventory, not a proof. It matches lines against
// a table of regular expressions (see Pattern and Patterns). It does not
// parse any language, follow variables, resolve imports or know whether a
// line is ever executed. A hit says "this line names this algorithm in this
// way"; the absence of hits says nothing. Every hit carries the confidence of
// the pattern that produced it, and rules should weigh it:
//
//   - high: the line calls an API, runs a command or sets a directive whose
//     only meaning is the named algorithm.
//   - medium: the token is specific but something is inferred: how a bare
//     curve constant is used, a default that depends on a tool version, a
//     JOSE name found as a plain string literal.
//   - low: the algorithm is inferred from a convention such as a file name.
//
// The scanner runs only when the user names paths (scan.Options.Paths, the
// --path flag). Without them the result is Skipped with the reason
// "no --path given". It reads files and nothing else: no commands, no
// network.
//
// # Which files are read
//
// Each path is a file or a directory that is walked without following
// symbolic links. A file is read when its name selects a language (below) or,
// for a name without a dot, when its first line is a "#!" line for sh, bash,
// zsh, ksh, dash, ash, python, ruby, node or php. Template suffixes such as
// ".j2", ".tmpl", ".erb", ".example" are ignored when deciding the language,
// so "sshd_config.j2" is read as an sshd_config. A file named "config" in a
// ".ssh" directory and "*.conf" in "sshd_config.d" or "ssh_config.d" are
// read as OpenSSH configuration.
//
// Not read:
//
//   - directories named .git, .hg, .svn, node_modules, bower_components,
//     vendor, site-packages, dist, build, target, .venv, venv, __pycache__,
//     .tox, .mypy_cache, .pytest_cache, .terraform, .next, .cache, .gradle
//     (a path given by the user is always read, whatever its name);
//   - files and directories matched by a ".kexdoctorignore" file at the top
//     of a scanned directory: one glob per line, "#" comments; a pattern
//     without "/" matches a name at any depth, a pattern with "/" matches the
//     path relative to the scanned directory, "**" matches any number of
//     directories, a trailing "/" restricts the pattern to directories;
//     negation ("!") is not supported;
//   - empty files, files over 1 MiB, files with a NUL byte in the first
//     8 KiB, lock files (package-lock.json, go.sum, Cargo.lock, "*.lock" and
//     the like), minified output by name ("*.min.js", "*.bundle.js") or by
//     content (more than half of the bytes in lines over 4 KiB);
//   - within a file: blank lines, full-line comments and lines over 4 KiB.
//
// A hit is suppressed by the text "kexdoctor:ignore" (any case) on its own
// line, or on a comment line directly above it.
//
// The walk stops after 50,000 hits or 300,000 files; one file contributes at
// most 1,000 hits. When a limit is reached, a path cannot be read or the
// context ends, Result.Partial says so. Files are matched by
// min(Options.Concurrency, 8) workers; the output order does not depend on
// the number of workers.
//
// # Assets
//
// The scanner emits one kind of asset, model.KindCodeReference
// ("code-reference"), one per hit. A list directive such as
// "ssl_ecdh_curve X25519:prime256v1" gives one asset per entry. On one line
// the same algorithm (scheme, Raw and Bits) is reported once, by the pattern
// with the highest confidence; text that one pattern used as its parameter
// ("elliptic.P256()" inside "ecdsa.GenerateKey(elliptic.P256(), ...)") is
// not reported a second time by another pattern.
//
//   - ID: model.NewAssetID over pattern, path relative to the scanned root,
//     line, match, Raw and Bits. It does not contain the root, so it is the
//     same for the same repository checked out elsewhere, and it changes when
//     the line moves.
//   - Kind: "code-reference".
//   - Name: "<path relative to the scanned root>:<line>", for example
//     "deploy/nginx.conf:12". For a path that is a single file the base name
//     is used.
//   - Usage: the Usage of the pattern: "signing", "key-exchange",
//     "authentication", "encryption" or "symmetric". It describes the place,
//     not the algorithm: an ECDSA key generated for a certificate is
//     "authentication", a bare curve constant is "signing" (the common
//     case) with medium confidence.
//   - Location.Path: the path as the user gave it, followed by the path below
//     it ("./repo/deploy/nginx.conf"). Location.Line: the 1-based line of the
//     match; for a command continued with trailing backslashes, the line the
//     matched text starts on. Host, Port and Detail are not set.
//   - Scanner: "code".
//
// Attrs (all strings):
//
//	pattern      ID of the pattern, stable across releases.
//	             Example: "go-ecdsa-generate"
//	description  The pattern's one-sentence description of what such a line
//	             does. Example: "nginx ssl_protocols lists the enabled TLS
//	             protocol versions"
//	category     What kind of text the pattern reads: "code" (a programming
//	             language API), "script" (a command line in a shell script,
//	             Dockerfile, Makefile or CI job), "config" (server, proxy or
//	             application configuration), "iac" (Terraform, Kubernetes
//	             manifests, Ansible, PKI tooling).
//	language     The language the file was read as, one of the names listed
//	             under "Languages" below. Example: "yaml"
//	confidence   "high", "medium" or "low", as defined above. A property of
//	             the pattern.
//	match        The matched text only: the directive or call, plus the
//	             command name and the parameter when they took part, joined
//	             with " ... " where text between them was left out. One line,
//	             at most 120 bytes, control characters removed. Never the
//	             whole source line, because lines can hold secrets.
//	             Example: "ssh-keygen ... -t rsa -b 4096"
//	root         The --path argument the file was found under, cleaned.
//	             Example: "./repo"
//	list_index   Only on entries of a list directive: the 1-based position of
//	             this entry among the reported entries of the list, which is
//	             the preference order where the directive has one.
//	             Example: "1"
//	list_size    Only with list_index: how many entries of the list were
//	             reported. Example: "3"
//
// Algorithms: exactly one entry per asset, always with Role
// model.RoleReferenced ("referenced"). Scheme comes from the pattern; Raw by
// scheme:
//
//	generic      Canonical names: "RSA", "DSA", "DH" (finite field), "ECDSA"
//	             and "ECDH" (curve not visible on the line), "ECDSA-P224",
//	             "ECDSA-P256", "ECDSA-P384", "ECDSA-P521", "ECDH-P256",
//	             "ECDH-P384", "ECDH-P521", "X25519", "X448", "Ed25519",
//	             "Ed448", "secp256k1", "ML-KEM-512", "ML-KEM-768",
//	             "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
//	             "SHA-1", "MD5". A curve name the tables do not know is
//	             reported as written. Pattern aws-elb-ssl-policy reports the
//	             policy name as written, e.g.
//	             "ELBSecurityPolicy-TLS13-1-2-2021-06".
//	             Bits is set only for "RSA", "DSA" and "DH", and only when the
//	             size is a literal the pattern could read (same statement or
//	             the lines the pattern looks at); otherwise 0. Curve sizes are
//	             part of Raw, never in Bits.
//	jose         The JWS or JWE "alg" value: "RS256", "RS384", "RS512",
//	             "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
//	             "ES256K", "HS256", "HS384", "HS512", "EdDSA", "ML-DSA-44",
//	             "ML-DSA-65", "ML-DSA-87"; for JWE "RSA-OAEP", "RSA-OAEP-256",
//	             "RSA-OAEP-384", "RSA-OAEP-512", "RSA1_5", "ECDH-ES",
//	             "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW".
//	             Library constants are mapped to these names. Bits is 0.
//	tls-group    IANA "TLS Supported Groups" names: "X25519", "X448",
//	             "secp256r1", "secp384r1", "secp521r1", "secp256k1",
//	             "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
//	             "MLKEM512", "MLKEM768", "MLKEM1024", "X25519Kyber768Draft00".
//	             Spellings such as prime256v1, P-256 and CurveP256 are mapped;
//	             a group that is not in the table is reported as written.
//	             Keywords ("auto", "default") and entries removed with "-" or
//	             "!" are not reported. Bits is 0.
//	tls-version  "SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2",
//	             "TLS 1.3". For a list (nginx ssl_protocols) every enabled
//	             version is an asset; for a minimum or maximum setting the
//	             pattern ID says which bound it is. Bits is 0.
//	tls-cipher   A cipher suite name as written in nginx ssl_ciphers, in
//	             IANA or OpenSSL spelling: "TLS_AES_128_GCM_SHA256",
//	             "ECDHE-RSA-AES128-GCM-SHA256". Cipher string keywords such
//	             as "HIGH" or "!aNULL" are not reported. Bits is 0.
//	x509-sig     A signature algorithm in the spelling of Go's
//	             x509.SignatureAlgorithm: "SHA256-RSA", "SHA256-RSAPSS",
//	             "ECDSA-SHA256", "ECDSA-SHA384", "DSA-SHA1", "MD5-RSA",
//	             "Ed25519", "ML-DSA-65" and so on. Used for Go x509 constants
//	             and Java Signature.getInstance names. Bits is 0.
//	ssh-kex      A KexAlgorithms entry as written, e.g.
//	             "mlkem768x25519-sha256", "curve25519-sha256@libssh.org".
//	             Bits is 0.
//	ssh-sig      A HostKeyAlgorithms or PubkeyAcceptedAlgorithms entry as
//	             written, e.g. "rsa-sha2-512", "ssh-ed25519",
//	             "ecdsa-sha2-nistp256-cert-v01@openssh.com". Bits is 0.
//	ssh-key      An OpenSSH public key type: "ssh-rsa", "ssh-dss",
//	             "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
//	             "ecdsa-sha2-nistp521", "ssh-ed25519",
//	             "sk-ecdsa-sha2-nistp256@openssh.com",
//	             "sk-ssh-ed25519@openssh.com", "ssh-mldsa44-ed25519",
//	             "ssh-mldsa87-p384". Bits is set for "ssh-rsa" and "ssh-dss"
//	             when the size is on the line ("-b 4096", "size: 4096");
//	             otherwise 0.
//
// For SSH lists a leading "+" or "^" (append, prepend to the default) is
// dropped and the entries are reported; a list that starts with "-" removes
// algorithms and is not reported. An entry with a wildcard ("curve25519-*")
// is reported as written.
//
// # Languages
//
// The "language" attribute and Pattern.Languages use these names. A file has
// exactly one language, chosen by its base name (case ignored, template
// suffixes removed); where globs overlap the earlier line wins:
//
//	go: *.go
//	python: *.py *.pyw *.pyi
//	javascript: *.js *.mjs *.cjs *.jsx
//	typescript: *.ts *.mts *.cts *.tsx
//	java: *.java
//	kotlin: *.kt *.kts
//	scala: *.scala *.sc
//	groovy: *.groovy *.gradle Jenkinsfile
//	rust: *.rs
//	c: *.c *.h
//	cpp: *.cc *.cpp *.cxx *.hpp *.hh *.hxx
//	csharp: *.cs
//	ruby: *.rb *.rake *.gemspec Rakefile Gemfile Vagrantfile
//	php: *.php *.phtml
//	shell: *.sh *.bash *.zsh *.ksh *.bats
//	dockerfile: Dockerfile Dockerfile.* *.dockerfile Containerfile Containerfile.*
//	makefile: Makefile GNUmakefile *.mk Justfile
//	yaml: *.yml *.yaml
//	json: *.json *.jsonc *.json5
//	toml: *.toml
//	env: .env .env.* *.env .envrc
//	properties: *.properties *.ini
//	nginx: nginx.conf *.nginx *.nginxconf
//	apache: httpd.conf apache2.conf httpd-ssl.conf ssl.conf .htaccess
//	haproxy: haproxy.cfg haproxy.conf haproxy-*.cfg
//	caddyfile: Caddyfile Caddyfile.* *.caddyfile *.caddy
//	sshconfig: sshd_config ssh_config
//	terraform: *.tf *.tofu *.hcl *.tfvars
//	conf: *.conf *.cnf *.cfg
//
// # Patterns
//
// Each line is: pattern ID (scheme, usage, confidence, category):
// description. The table itself is available from Patterns. IDs are never
// reused; a test keeps this list identical to the table.
//
// Go:
//
//	go-ecdsa-generate (generic, signing, high, code): Go crypto/ecdsa generates a key; the curve is reported when it is passed as elliptic.P256() and the like
//	go-elliptic-curve (generic, signing, medium, code): Go crypto/elliptic curve constructor; how the curve is used is not visible on the line
//	go-ecdh-curve (generic, key-exchange, high, code): Go crypto/ecdh curve used for key agreement
//	go-curve25519 (generic, key-exchange, high, code): Go golang.org/x/crypto/curve25519 scalar multiplication (X25519 key agreement)
//	go-ed25519-generate (generic, signing, high, code): Go crypto/ed25519 creates a signing key
//	go-rsa-generate (generic, signing, high, code): Go crypto/rsa generates a key; the size is reported when it is a literal
//	go-dsa-generate (generic, signing, high, code): Go crypto/dsa generates parameters or a key
//	go-tls-curve (tls-group, key-exchange, high, code): Go crypto/tls key exchange group constant, as listed in Config.CurvePreferences
//	go-x509-signature-algorithm (x509-sig, signing, high, code): Go crypto/x509 signature algorithm constant
//	go-jwt-signing-method (jose, authentication, high, code): Go golang-jwt signing method
//	go-jose-algorithm (jose, authentication, high, code): Go go-jose or jwx signature algorithm constant
//	go-mlkem (generic, key-exchange, high, code): Go crypto/mlkem key generation or key parsing (ML-KEM, FIPS 203)
//	go-mldsa (generic, signing, high, code): Go crypto/mldsa parameter set (ML-DSA, FIPS 204)
//
// Python:
//
//	py-cryptography-curve (generic, signing, medium, code): Python cryptography elliptic curve class; how the curve is used is not visible on the line
//	py-cryptography-ecdh (generic, key-exchange, high, code): Python cryptography ECDH key agreement; the curve belongs to the key and is not visible on the line
//	py-cryptography-eddsa (generic, signing, high, code): Python cryptography creates or loads an Ed25519 or Ed448 signing key
//	py-cryptography-xdh (generic, key-exchange, high, code): Python cryptography creates or loads an X25519 or X448 key agreement key
//	py-cryptography-rsa-generate (generic, signing, high, code): Python cryptography generates an RSA or DSA key; the size is reported when key_size is a literal
//	py-cryptography-dh-parameters (generic, key-exchange, high, code): Python cryptography generates finite-field Diffie-Hellman parameters
//	py-pycryptodome-generate (generic, signing, high, code): Python PyCryptodome generates an RSA or DSA key of the given size
//	py-pycryptodome-ecc (generic, signing, high, code): Python PyCryptodome generates an elliptic-curve key on the named curve
//	py-paramiko-key (generic, authentication, medium, code): Python paramiko SSH key class; for ECDSA the curve is reported when generate(bits=...) is on the line
//
// JavaScript and TypeScript:
//
//	js-generate-key-pair (generic, signing, high, code): Node.js crypto.generateKeyPair of a signature or RSA key; modulusLength or namedCurve is reported when present
//	js-generate-key-pair-exchange (generic, key-exchange, high, code): Node.js crypto.generateKeyPair of a key agreement or KEM key
//	js-webcrypto-signature (generic, signing, high, code): WebCrypto algorithm object for signing; namedCurve or modulusLength is reported when present
//	js-webcrypto-key-agreement (generic, key-exchange, high, code): WebCrypto algorithm object for key agreement or a KEM; namedCurve is reported when present
//	js-webcrypto-rsa-oaep (generic, encryption, high, code): WebCrypto algorithm object for RSA-OAEP encryption; modulusLength is reported when present
//	js-named-curve (generic, signing, medium, code): JavaScript namedCurve option on its own; how the curve is used is not visible on the line
//	js-create-ecdh (generic, key-exchange, high, code): Node.js crypto.createECDH key agreement on the named curve
//	js-create-diffie-hellman (generic, key-exchange, high, code): Node.js crypto.createDiffieHellman with a generated prime of the given size
//	js-elliptic-curve (generic, signing, medium, code): JavaScript elliptic package curve constructor
//	js-noble-curves (generic, signing, medium, code): JavaScript import of a @noble/curves curve module
//
// Java, Kotlin, Scala and Groovy:
//
//	jvm-keypairgenerator (generic, signing, high, code): Java KeyPairGenerator for a signature or RSA key; the size or curve is reported when initialize(...) or ECGenParameterSpec follows
//	jvm-keypairgenerator-exchange (generic, key-exchange, high, code): Java KeyPairGenerator for a key agreement or KEM key
//	jvm-ec-genparameterspec (generic, signing, medium, code): Java ECGenParameterSpec names a curve; how the key is used is not visible on the line
//	jvm-signature (x509-sig, signing, high, code): Java Signature.getInstance with a named signature algorithm
//	jvm-key-agreement (generic, key-exchange, high, code): Java KeyAgreement.getInstance; for ECDH the curve belongs to the key and is not visible on the line
//	jvm-cipher-rsa (generic, encryption, high, code): Java Cipher.getInstance with an RSA transformation (public-key encryption or key transport)
//	jvm-jws-algorithm (jose, authentication, high, code): Java JWT library algorithm constant (Nimbus JWSAlgorithm, jjwt SignatureAlgorithm or Jwts.SIG)
//	jvm-auth0-jwt-algorithm (jose, authentication, high, code): Java auth0 java-jwt Algorithm factory method
//	jvm-tls-named-groups (tls-group, key-exchange, high, config): Java jdk.tls.namedGroups property, the list of TLS key exchange groups the JVM offers
//
// Rust:
//
//	rust-curve-crate-ecdh (generic, key-exchange, high, code): Rust p256, p384, p521 or k256 crate used for ECDH key agreement
//	rust-curve-crate (generic, signing, medium, code): Rust p256, p384, p521 or k256 crate path; signatures unless the path continues with ::ecdh
//	rust-ed25519-dalek (generic, signing, high, code): Rust ed25519_dalek crate path
//	rust-x25519-dalek (generic, key-exchange, high, code): Rust x25519_dalek crate path
//	rust-ring-ecdsa (generic, signing, high, code): Rust ring ECDSA signing or verification algorithm constant
//	rust-ring-ed25519 (generic, signing, high, code): Rust ring Ed25519 key pair or verification algorithm
//	rust-ring-rsa (generic, signing, high, code): Rust ring RSA signature algorithm constant
//	rust-ring-agreement (generic, key-exchange, high, code): Rust ring key agreement algorithm constant
//	rust-rsa-generate (generic, signing, high, code): Rust rsa crate or openssl crate generates an RSA key; the size is reported when it is a literal
//	rust-rcgen-algorithm (generic, signing, high, code): Rust rcgen certificate signature algorithm constant
//	rust-jsonwebtoken-algorithm (jose, authentication, high, code): Rust jsonwebtoken Algorithm variant
//	rust-ml-kem (generic, key-exchange, medium, code): Rust ml-kem crate parameter set type (ML-KEM, FIPS 203)
//
// C and C++:
//
//	c-openssl-nid-curve (generic, signing, medium, code): OpenSSL NID of a NIST curve; how the key is used is not visible on the line
//	c-openssl-eddsa (generic, signing, high, code): OpenSSL key type or NID for Ed25519 or Ed448
//	c-openssl-xdh (generic, key-exchange, high, code): OpenSSL key type or NID for X25519 or X448
//	c-openssl-rsa-generate (generic, signing, high, code): OpenSSL RSA key generation call; the size is reported when it is a literal
//	c-openssl-ec-generate (generic, signing, high, code): OpenSSL EVP_EC_gen generates an EC key on the named curve
//	c-openssl-groups-list (tls-group, key-exchange, high, code): OpenSSL SSL_CTX_set1_groups_list or its curves alias sets the TLS key exchange groups
//	c-libsodium-sign (generic, signing, high, code): libsodium signature call (Ed25519)
//	c-libsodium-exchange (generic, key-exchange, high, code): libsodium key exchange, box or scalar multiplication call (X25519)
//
// C# (.NET):
//
//	dotnet-ecdsa-create (generic, signing, high, code): .NET ECDsa.Create; the curve is reported when it is passed as ECCurve.NamedCurves
//	dotnet-ecdh-create (generic, key-exchange, high, code): .NET ECDiffieHellman.Create; the curve is reported when it is passed as ECCurve.NamedCurves
//	dotnet-named-curve (generic, signing, medium, code): .NET ECCurve.NamedCurves constant; how the curve is used is not visible on the line
//	dotnet-rsa-create (generic, signing, high, code): .NET RSA.Create or an RSA provider constructor; the size is reported when it is a literal
//	dotnet-security-algorithms (jose, authentication, high, code): .NET Microsoft.IdentityModel SecurityAlgorithms constant for a token signature
//
// Ruby:
//
//	ruby-openssl-ec (generic, signing, high, code): Ruby OpenSSL::PKey::EC key or group on the named curve
//	ruby-openssl-rsa (generic, signing, high, code): Ruby OpenSSL::PKey::RSA or DSA generates a key of the given size
//	ruby-openssl-generate-key (generic, signing, high, code): Ruby OpenSSL::PKey.generate_key with a named signature algorithm
//
// PHP:
//
//	php-openssl-keytype (generic, signing, high, code): PHP openssl key type constant; private_key_bits or curve_name is reported when it is nearby
//	php-openssl-curve-name (generic, signing, high, code): PHP openssl curve_name option
//	php-openssl-key-bits (generic, signing, medium, code): PHP openssl private_key_bits option; the key type is RSA unless private_key_type says otherwise
//	php-sodium-sign (generic, signing, high, code): PHP sodium signature call (Ed25519)
//	php-sodium-exchange (generic, key-exchange, high, code): PHP sodium key exchange or box key pair (X25519)
//
// JOSE/JWT names and secp256k1, in several languages and in configuration files:
//
//	jose-alg-code (jose, authentication, high, code): JWT signature algorithm passed as an alg, algorithm or algorithms option in code
//	jose-jwe-alg-code (jose, encryption, high, code): JWE public-key algorithm passed as an alg option in code
//	jose-alg-literal (jose, authentication, medium, code): JWT signature algorithm name as a string literal; the surrounding call is not checked
//	jose-alg-config (jose, authentication, high, config): JWT signature algorithm set in configuration: an "alg" member or a key such as JWT_ALGORITHM
//	jose-jwe-alg-config (jose, encryption, high, config): JWE public-key algorithm set in configuration
//	secp256k1-identifier (generic, signing, medium, code): The secp256k1 curve named in an identifier, import or string
//
// Shell scripts, Dockerfiles, Makefiles, CI jobs in YAML, Terraform provisioners:
//
//	shell-ssh-keygen (ssh-key, authentication, high, script): ssh-keygen creates a key of the type given with -t; -b selects the RSA size or the ECDSA curve
//	shell-openssl-genrsa (generic, authentication, high, script): openssl genrsa generates an RSA key; the size is reported when it is on the command line
//	shell-openssl-ecparam (generic, authentication, high, script): openssl ecparam selects a named curve for an EC key
//	shell-openssl-genpkey (generic, authentication, high, script): openssl genpkey generates a signature or RSA key; rsa_keygen_bits or ec_paramgen_curve is reported when present
//	shell-openssl-genpkey-exchange (generic, key-exchange, high, script): openssl genpkey generates a key agreement or KEM key
//	shell-openssl-req-newkey (generic, authentication, high, script): openssl req -newkey generates the key of a certificate request; the RSA size or EC curve is reported when present
//	shell-openssl-pkeyopt-curve (generic, authentication, high, script): openssl -pkeyopt ec_paramgen_curve selects the curve of an EC key
//	shell-openssl-pkeyopt-rsa-bits (generic, authentication, high, script): openssl -pkeyopt rsa_keygen_bits sets the size of an RSA key
//	shell-openssl-dhparam (generic, key-exchange, high, script): openssl dhparam generates finite-field Diffie-Hellman parameters
//	shell-openssl-legacy-digest (generic, signing, medium, script): openssl req, x509, ca, dgst, cms or smime is told to use the SHA-1 or MD5 digest
//	shell-tls-groups-flag (tls-group, key-exchange, high, script): openssl s_client, s_server or curl is told which TLS key exchange groups to offer
//	shell-certbot-key-type (generic, authentication, high, script): certbot --key-type; the RSA size or curve is reported when --rsa-key-size or --elliptic-curve is on the command line (the default curve depends on the certbot version)
//	shell-certbot-elliptic-curve (generic, authentication, high, script): certbot --elliptic-curve selects the curve of an ECDSA certificate key
//	shell-certbot-rsa-key-size (generic, authentication, high, script): certbot --rsa-key-size sets the size of an RSA certificate key
//	shell-acme-sh-keylength (generic, authentication, high, script): acme.sh --keylength or --accountkeylength: a number is an RSA size, ec-256, ec-384 and ec-521 are curves
//	shell-lego-key-type (generic, authentication, high, script): lego --key-type: rsa2048 to rsa8192, ec256 or ec384
//	shell-step-kty (generic, authentication, high, script): smallstep step --kty selects the key type; --curve or --size is reported when present (EC defaults to P-256, OKP to Ed25519)
//	shell-keytool-keyalg (generic, authentication, high, script): Java keytool -keyalg selects the key algorithm; -keysize or -groupname is reported when present (the default EC curve depends on the JDK version)
//	shell-gpg-quick-key (generic, signing, medium, script): gpg --quick-generate-key or --quick-add-key with a signing algorithm such as rsa4096, ed25519 or nistp256
//	shell-gpg-quick-key-encryption (generic, encryption, medium, script): gpg --quick-generate-key or --quick-add-key with an encryption algorithm (cv25519 or cv448)
//	shell-gpg-batch-key-type (generic, signing, high, script): GnuPG unattended key generation parameter Key-Type; Key-Length or Key-Curve is reported when it follows
//
// Server and proxy configuration:
//
//	nginx-ssl-ecdh-curve (tls-group, key-exchange, high, config): nginx ssl_ecdh_curve lists the TLS key exchange groups the server accepts, in preference order
//	nginx-ssl-protocols (tls-version, key-exchange, high, config): nginx ssl_protocols lists the enabled TLS protocol versions
//	nginx-ssl-ciphers (tls-cipher, symmetric, high, config): nginx ssl_ciphers; only entries that name a single cipher suite are reported
//	apache-ssl-openssl-conf-cmd-groups (tls-group, key-exchange, high, config): Apache SSLOpenSSLConfCmd Groups (or Curves) lists the TLS key exchange groups, in preference order
//	apache-ssl-protocol (tls-version, key-exchange, high, config): Apache SSLProtocol names TLS protocol versions; versions removed with '-' are not reported and 'all' is not expanded
//	haproxy-ssl-default-curves (tls-group, key-exchange, high, config): HAProxy ssl-default-bind-curves or ssl-default-server-curves lists the TLS key exchange groups
//	haproxy-bind-curves (tls-group, key-exchange, high, config): HAProxy curves option on a bind, server or default-server line
//	haproxy-ssl-min-ver (tls-version, key-exchange, high, config): HAProxy ssl-min-ver sets the lowest TLS protocol version
//	haproxy-ssl-max-ver (tls-version, key-exchange, high, config): HAProxy ssl-max-ver sets the highest TLS protocol version
//	haproxy-force-tls-version (tls-version, key-exchange, high, config): HAProxy force-tlsv1x pins a single TLS protocol version
//	caddy-curves (tls-group, key-exchange, high, config): Caddyfile tls curves lists the TLS key exchange groups
//	caddy-key-type (generic, authentication, high, config): Caddyfile tls key_type selects the certificate key type
//	caddy-protocols (tls-version, key-exchange, high, config): Caddyfile tls protocols sets the lowest and, optionally, the highest TLS protocol version
//	envoy-ecdh-curves (tls-group, key-exchange, high, config): Envoy TlsParameters ecdh_curves lists the TLS key exchange groups
//	traefik-curve-preferences (tls-group, key-exchange, high, config): Traefik TLS option curvePreferences lists the TLS key exchange groups
//
// OpenSSH configuration:
//
//	ssh-kex-algorithms (ssh-kex, key-exchange, high, config): OpenSSH KexAlgorithms lists key exchange algorithms, in preference order
//	ssh-host-key-algorithms (ssh-sig, authentication, high, config): OpenSSH HostKeyAlgorithms lists the host key signature algorithms offered or accepted
//	ssh-pubkey-accepted-algorithms (ssh-sig, authentication, high, config): OpenSSH PubkeyAcceptedAlgorithms (formerly PubkeyAcceptedKeyTypes) lists the user key signature algorithms
//	ssh-host-key-file (ssh-key, authentication, low, config): sshd HostKey with a conventionally named file; the key type is inferred from the name, and for ECDSA the curve is assumed to be the ssh-keygen default
//
// Infrastructure as code and PKI tooling:
//
//	terraform-tls-private-key (generic, authentication, high, iac): Terraform tls_private_key algorithm; rsa_bits or ecdsa_curve is reported when set (the provider defaults are RSA 2048 and P-224)
//	terraform-rsa-bits (generic, authentication, high, iac): Terraform rsa_bits argument sets the size of a generated RSA key
//	terraform-ecdsa-curve (generic, authentication, high, iac): Terraform ecdsa_curve argument selects the curve of a generated ECDSA key
//	terraform-aws-key-algorithm (generic, authentication, high, iac): Terraform AWS key_algorithm of an ACM certificate or private CA, such as RSA_2048 or EC_prime256v1
//	aws-elb-ssl-policy (generic, key-exchange, high, iac): AWS load balancer TLS security policy name; the name stands for a fixed set of protocol versions, cipher suites and key exchange groups and is reported as written
//	terraform-min-tls-version (tls-version, key-exchange, high, iac): Terraform min_tls_version or minimum_tls_version of a cloud resource, such as google_compute_ssl_policy
//	aws-kms-key-spec-encrypt (generic, encryption, high, iac): AWS KMS asymmetric RSA key (customer_master_key_spec, KeySpec) with key_usage ENCRYPT_DECRYPT next to it: public-key encryption
//	aws-kms-key-spec-encrypt-default (generic, encryption, medium, iac): AWS KMS asymmetric RSA key (customer_master_key_spec, KeySpec) with no key_usage next to it; the Terraform AWS provider then sets ENCRYPT_DECRYPT, public-key encryption
//	aws-kms-key-spec-kem (generic, key-exchange, high, iac): AWS KMS ML-KEM key (customer_master_key_spec, KeySpec ML_KEM_512, ML_KEM_768 or ML_KEM_1024); its only key usage is ENCAPSULATE_DECAPSULATE
//	aws-kms-key-spec-sign (generic, signing, high, iac): AWS KMS asymmetric key (customer_master_key_spec, KeySpec) with key_usage SIGN_VERIFY next to it
//	aws-kms-key-spec-agreement (generic, key-exchange, high, iac): AWS KMS elliptic-curve key (customer_master_key_spec, KeySpec) with key_usage KEY_AGREEMENT next to it: ECDH
//	gcp-kms-rsa-decrypt (generic, encryption, high, iac): Google Cloud KMS key version algorithm RSA_DECRYPT_OAEP_<size>_<hash>: public-key encryption
//	gcp-kms-rsa-sign (generic, signing, high, iac): Google Cloud KMS key version algorithm RSA_SIGN_PSS_<size>_<hash> or RSA_SIGN_PKCS1_<size>_<hash>
//	gcp-kms-ec-sign (generic, signing, high, iac): Google Cloud KMS key version algorithm EC_SIGN_<curve>_<hash>
//	aws-cloudfront-min-protocol (tls-version, key-exchange, high, iac): AWS CloudFront minimum_protocol_version (MinimumProtocolVersion) of a distribution's viewer certificate, such as TLSv1.2_2021; the oldest TLS version viewers may use
//	aws-ses-dkim-key-length (generic, signing, high, iac): AWS SES v2 next_signing_key_length of an email identity: the RSA size of the Easy DKIM signing key
//	k8s-tls-min-version (tls-version, key-exchange, high, iac): Kubernetes component flag or config key tls-min-version (kube-apiserver, kubelet, RKE2 and K3s arguments), written as VersionTLS12
//	k8s-cert-manager-annotation-key (generic, authentication, high, iac): cert-manager.io/private-key-algorithm annotation on an Ingress or Gateway; cert-manager.io/private-key-size is reported when set
//	k8s-cert-manager-annotation-default-key (generic, authentication, medium, iac): cert-manager.io/cluster-issuer or cert-manager.io/issuer annotation with no private-key-algorithm annotation next to it; cert-manager then requests a certificate for an RSA key (2048 bits unless private-key-size says otherwise)
//	terraform-azurerm-key-type (generic, signing, medium, iac): Terraform azurerm Key Vault key_type; curve or key_size is reported when set (the API default curve is P-256)
//	vault-pki-key-type (generic, authentication, medium, iac): HashiCorp Vault PKI role key_type; key_bits is reported when set (Vault defaults to 2048 for rsa and 256 for ec)
//	k8s-cert-manager-private-key (generic, authentication, high, iac): cert-manager Certificate spec.privateKey.algorithm; size is reported when set (cert-manager defaults to RSA 2048, ECDSA 256 and ML-DSA-44)
//	ansible-openssh-keypair (ssh-key, authentication, high, iac): Ansible community.crypto.openssh_keypair type; size selects the RSA size or the ECDSA curve (the module default for ECDSA is 256)
//	ansible-openssl-privatekey (generic, authentication, high, iac): Ansible community.crypto.openssl_privatekey type; size or curve is reported when set
//	cfssl-key-algo (generic, authentication, high, config): cfssl request "key" object: "algo" with its "size" (an RSA size or an ECDSA curve size)
package codescan
