package codescan

import "github.com/denys-zarubin/kexdoctor/internal/model"

// Protocol version words of nginx and Apache.
const tlsVersionWord = `SSLv2|SSLv3|TLSv1\.[123]|TLSv1`

// suiteName accepts the entries of a cipher string that name one suite:
// OpenSSL names ("ECDHE-RSA-AES128-GCM-SHA256") and TLS 1.3 names
// ("TLS_AES_128_GCM_SHA256"). Group keywords such as HIGH or EECDH+AESGCM
// and commands such as @SECLEVEL=2 are not suites and are not reported.
const suiteName = `^(?:TLS_[A-Z0-9_]+|[A-Z0-9]+(?:-[A-Z0-9]+)+)$`

// serverPatterns reads web server and proxy configuration found in a
// repository: nginx, Apache httpd, HAProxy, Caddy, Envoy and Traefik.
// Directive names and value syntax were checked against each project's
// reference documentation in December 2026.
//
// The dedicated server-config scanner reads the configuration that is live
// on this machine. These rows find the same directives in files that are
// only templates or deployment sources.
func serverPatterns() []Pattern {
	groups := tlsGroups()
	versions := tlsVersions()
	nginx := langs(langNginx, langConf, langYAML)
	apache := langs(langApache, langConf)
	haproxy := langs(langHAProxy, langConf)
	caddy := langs(langCaddyfile)
	// nginx directives, and the same settings as keys of the ingress-nginx
	// ConfigMap ("ssl-protocols: TLSv1.2 TLSv1.3").
	nginxKey := func(name string) string {
		return `\b` + name + `["']?(?:\s*:\s*|\s+)["']?`
	}
	return []Pattern{
		{
			ID:          "nginx-ssl-ecdh-curve",
			Description: "nginx ssl_ecdh_curve lists the TLS key exchange groups the server accepts, in preference order",
			Languages:   nginx,
			Regexp:      nginxKey(`ssl[-_]ecdh[-_]curve`) + `(?P<list>` + groupList + `)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "nginx-ssl-protocols",
			Description: "nginx ssl_protocols lists the enabled TLS protocol versions",
			Languages:   nginx,
			Regexp:      nginxKey(`(?:proxy_|grpc_|uwsgi_)?ssl[-_]protocols`) + `(?P<list>(?:` + tlsVersionWord + `)(?:[ \t]+(?:` + tlsVersionWord + `))*)`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "nginx-ssl-ciphers",
			Description: "nginx ssl_ciphers; only entries that name a single cipher suite are reported",
			Languages:   nginx,
			Regexp:      nginxKey(`(?:proxy_)?ssl[-_]ciphers`) + `(?P<list>[\w!+:@=.-]+)`,
			Entry:       suiteName,
			Scheme:      model.SchemeTLSCipher,
			Usage:       model.UsageSymmetric,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "apache-ssl-openssl-conf-cmd-groups",
			Description: "Apache SSLOpenSSLConfCmd Groups (or Curves) lists the TLS key exchange groups, in preference order",
			Languages:   apache,
			Regexp:      `(?i:\bSSLOpenSSLConfCmd\s+(?:Curves|Groups))\s+["']?(?P<list>` + groupList + `)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "apache-ssl-protocol",
			Description: "Apache SSLProtocol names TLS protocol versions; versions removed with '-' are not reported and 'all' is not expanded",
			Languages:   apache,
			Regexp:      `(?i:\bSSL(?:Proxy)?Protocol(?P<list>(?:[ \t]+[+-]?(?:all|` + tlsVersionWord + `))+))`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "haproxy-ssl-default-curves",
			Description: "HAProxy ssl-default-bind-curves or ssl-default-server-curves lists the TLS key exchange groups",
			Languages:   haproxy,
			Regexp:      `\bssl-default-(?:bind|server)-curves\s+(?P<list>` + groupList + `)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "haproxy-bind-curves",
			Description: "HAProxy curves option on a bind, server or default-server line",
			Languages:   haproxy,
			Command:     `^\s*(?:bind|server|default-server)\s`,
			Regexp:      `\scurves\s+(?P<list>` + groupList + `)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "haproxy-ssl-min-ver",
			Description: "HAProxy ssl-min-ver sets the lowest TLS protocol version",
			Languages:   haproxy,
			Regexp:      `\bssl-min-ver\s+(?P<alg>SSLv3|TLSv1\.[0-3])\b`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "haproxy-ssl-max-ver",
			Description: "HAProxy ssl-max-ver sets the highest TLS protocol version",
			Languages:   haproxy,
			Regexp:      `\bssl-max-ver\s+(?P<alg>SSLv3|TLSv1\.[0-3])\b`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "haproxy-force-tls-version",
			Description: "HAProxy force-tlsv1x pins a single TLS protocol version",
			Languages:   haproxy,
			Regexp:      `\bforce-(?P<alg>sslv3|tlsv1[0-3])\b`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "caddy-curves",
			Description: "Caddyfile tls curves lists the TLS key exchange groups",
			Languages:   caddy,
			Regexp:      `^\s*curves(?P<list>(?:[ \t]+(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|x25519|secp256r1|secp384r1|secp521r1))+)`,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "caddy-key-type",
			Description: "Caddyfile tls key_type selects the certificate key type",
			Languages:   caddy,
			Regexp:      `^\s*key_type[ \t]+(?P<alg>ed25519|p256|p384|rsa)(?P<param>2048|3072|4096)?\b`,
			Scheme:      model.SchemeGeneric,
			Values: map[string]string{
				"ed25519": rawEd25519, "p256": rawECDSAP256, "p384": rawECDSAP384, "rsa": rawRSA,
			},
			Usage:      model.UsageAuthentication,
			Confidence: ConfidenceHigh,
			Category:   CategoryConfig,
		},
		{
			ID:          "caddy-protocols",
			Description: "Caddyfile tls protocols sets the lowest and, optionally, the highest TLS protocol version",
			Languages:   caddy,
			Regexp:      `^\s*protocols(?P<list>(?:[ \t]+tls1\.[0-3])+)`,
			Scheme:      model.SchemeTLSVersion,
			Values:      versions,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "envoy-ecdh-curves",
			Description: "Envoy TlsParameters ecdh_curves lists the TLS key exchange groups",
			Languages:   langs(langYAML, langJSON),
			Regexp:      `\becdh_curves["']?\s*:\s*\[?\s*(?P<list>(?:["']?(?:X25519MLKEM768|X25519Kyber768Draft00|X25519|P-256|P-384|P-521)["']?[\s,]*)*)`,
			BlockList:   true,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "traefik-curve-preferences",
			Description: "Traefik TLS option curvePreferences lists the TLS key exchange groups",
			Languages:   langs(langYAML, langTOML, langJSON),
			Regexp:      `\bcurvePreferences["']?\s*[:=]\s*\[?\s*(?P<list>(?:["']?(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM1024|CurveP256|CurveP384|CurveP521|X25519)["']?[\s,]*)*)`,
			BlockList:   true,
			Scheme:      model.SchemeTLSGroup,
			Values:      groups,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
	}
}

// sshPatterns reads OpenSSH directives outside the machine's own
// configuration: sshd_config and ssh_config templates in a repository, and
// "-o" options on command lines. A list that starts with "-" removes
// algorithms and is not reported; "+" and "^" lists are.
func sshPatterns() []Pattern {
	files := langs(langSSHConfig, langConf, langYAML, langShell, langDockerfile, langMakefile)
	// keyword followed by "=" or blanks, an optional quote and list sign.
	directive := func(names string) string {
		return `(?i:(?:\b|-o)(?:` + names + `))(?:\s*=\s*|\s+)["']?[+^]?(?P<list>` + sshList + `)`
	}
	return []Pattern{
		{
			ID:          "ssh-kex-algorithms",
			Description: "OpenSSH KexAlgorithms lists key exchange algorithms, in preference order",
			Languages:   files,
			Regexp:      directive(`KexAlgorithms`),
			Scheme:      model.SchemeSSHKex,
			Usage:       model.UsageKeyExchange,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "ssh-host-key-algorithms",
			Description: "OpenSSH HostKeyAlgorithms lists the host key signature algorithms offered or accepted",
			Languages:   files,
			Regexp:      directive(`HostKeyAlgorithms`),
			Scheme:      model.SchemeSSHSig,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "ssh-pubkey-accepted-algorithms",
			Description: "OpenSSH PubkeyAcceptedAlgorithms (formerly PubkeyAcceptedKeyTypes) lists the user key signature algorithms",
			Languages:   files,
			Regexp:      directive(`PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes`),
			Scheme:      model.SchemeSSHSig,
			Usage:       model.UsageAuthentication,
			Confidence:  ConfidenceHigh,
			Category:    CategoryConfig,
		},
		{
			ID:          "ssh-host-key-file",
			Description: "sshd HostKey with a conventionally named file; the key type is inferred from the name, and for ECDSA the curve is assumed to be the ssh-keygen default",
			Languages:   langs(langSSHConfig, langConf),
			Regexp:      `(?i:^\s*HostKey)\s+\S*ssh_host_(?P<alg>rsa|ecdsa|ed25519|dsa|mldsa44_ed25519|mldsa87_p384)_key\b`,
			Scheme:      model.SchemeSSHKey,
			Values: map[string]string{
				"rsa": sshRSA, "dsa": sshDSA, "ecdsa": sshECDSA256, "ed25519": sshEd25519,
				"mldsa44_ed25519": sshMLDSA44Ed25519, "mldsa87_p384": sshMLDSA87P384,
			},
			Usage:      model.UsageAuthentication,
			Confidence: ConfidenceLow,
			Category:   CategoryConfig,
		},
	}
}
