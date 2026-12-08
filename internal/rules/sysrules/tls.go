package sysrules

import (
	"fmt"
	"strings"

	"github.com/denys-zarubin/kexdoctor/internal/compat"
	"github.com/denys-zarubin/kexdoctor/internal/model"
	"github.com/denys-zarubin/kexdoctor/internal/rules"
)

func init() {
	rules.Register(rules.Rule{
		ID:    "SYS-TLS-001",
		Title: "A program's TLS library lacks the target group",
		Summary: "Looks at each installed program that reports its TLS library (curl, openssl, Python, Node.js, web servers) and checks whether that library can negotiate the policy's target TLS group, such as X25519MLKEM768. " +
			"A program on an older library uses a classical key exchange for every connection, whatever the server offers, and no setting changes that. " +
			"The answer comes from the group list OpenSSL prints on this machine or from version tables; a library kexdoctor has no data for produces no finding.",
		Kinds:   []model.AssetKind{model.KindSoftware},
		Sources: []string{srcRFC10024, srcNSAPress},
		Check:   checkTLSLibraries,
	})
}

// parseLibrary splits an ssl_library value ("OpenSSL 3.5.10", "LibreSSL
// 3.3.6", "mbed TLS 2.28.3", "BoringSSL") into name and version. The version
// is empty when the last word does not start with a digit.
func parseLibrary(s string) (name, version string) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", ""
	}
	last := fields[len(fields)-1]
	if len(fields) > 1 && last[0] >= '0' && last[0] <= '9' {
		return strings.Join(fields[:len(fields)-1], " "), last
	}
	return strings.Join(fields, " "), ""
}

// stackNames gives compat's software names their usual spelling.
var stackNames = map[string]string{"openssl": "OpenSSL", "libressl": "LibreSSL", "gnutls": "GnuTLS", "go": "Go", "java": "Java"}

func stackName(software string) string {
	if n, ok := stackNames[software]; ok {
		return n
	}
	return software
}

// compatLibrary maps a library name to compat's software name, or "" when
// compat has no table for it.
func compatLibrary(name string) string {
	switch strings.ToLower(strings.ReplaceAll(name, " ", "")) {
	case "openssl":
		return "openssl"
	case "libressl":
		return "libressl"
	case "gnutls":
		return "gnutls"
	}
	return ""
}

// tlsAnswer says whether a library can negotiate a group and how that was
// established.
type tlsAnswer struct {
	capable bool
	known   bool
	basis   string // evidence line
}

// tlsCapability decides whether the TLS stack named by software and version
// can negotiate target. lib is the ssl_library string when the stack is a
// library a program links, or "" for a stack that is the program itself.
func tlsCapability(c *rules.Context, lib, software, version, target string) tlsAnswer {
	// 1. What OpenSSL printed on this machine, when it is the same library.
	if lib != "" {
		for _, o := range softwareNamed(c, "openssl") {
			if o.Attr("tls_group_list") != "listed" || !strings.EqualFold(o.Attr("ssl_library"), lib) {
				continue
			}
			has, listed := supportsAlgo(o, model.SchemeTLSGroup, target)
			if !listed {
				continue
			}
			if has {
				return tlsAnswer{capable: true, known: true, basis: fmt.Sprintf("`openssl list -tls-groups` (%s, %s) lists %s", o.Location.Path, lib, target)}
			}
			return tlsAnswer{known: true, basis: fmt.Sprintf("`openssl list -tls-groups` (%s, %s) does not list %s", o.Location.Path, lib, target)}
		}
	}
	if software == "" || version == "" {
		return tlsAnswer{}
	}
	// 2. The version table.
	feature := "tls-group:" + target
	if supported, known := compat.Supports(software, version, feature); known {
		f, _ := compat.Feature(software, feature)
		if supported {
			return tlsAnswer{capable: true, known: true, basis: fmt.Sprintf("%s has %s from %s (compat)", stackName(software), target, f.Since)}
		}
		return tlsAnswer{known: true, basis: fmt.Sprintf("%s has %s from %s; this is %s (compat: %s)", stackName(software), target, f.Since, version, f.Source.Title)}
	}
	// 3. No row for this group. If this version predates every post-quantum
	// group the table knows for the software, it cannot have this one either.
	first, rows := "", 0
	for _, f := range compat.FeaturesOf(software) {
		if !strings.HasPrefix(f.Feature, "tls-group:") {
			continue
		}
		rows++
		supported, known := compat.Supports(software, version, f.Feature)
		if !known || supported {
			return tlsAnswer{}
		}
		if older, ok := olderThan(f.Since, first); first == "" || (ok && older) {
			first = f.Since
		}
	}
	if rows == 0 {
		return tlsAnswer{}
	}
	return tlsAnswer{known: true, basis: fmt.Sprintf("%s %s has no post-quantum TLS group; the first one arrived in %s (compat)", stackName(software), version, first)}
}

// tlsProgram is one program whose TLS stack is checked.
type tlsProgram struct {
	asset    *model.Asset
	name     string
	lib      string // ssl_library value; "" when the program is its own stack
	software string // compat software name
	version  string // version of the stack
	stack    string // display name of the stack: "LibreSSL 3.3.6", "Go 1.22.1"
	basis    string // how the capability was established
	viaCurl  *model.Asset
}

// ownStacks are programs that implement TLS themselves and have compat rows.
var ownStacks = map[string]string{"gnutls": "GnuTLS", "go": "Go", "java": "Java"}

// tlsDepends says what relies on a program's TLS stack.
var tlsDepends = map[string]string{
	"openssl": "the openssl command and programs that load the same library",
	"curl":    "curl and the scripts and programs that call it",
	"git":     "git over HTTPS (clone, fetch and push to https:// remotes); git over SSH does not use this library",
	"python":  "Python programs that use the ssl module",
	"nodejs":  "Node.js programs that use its built-in TLS",
	"nginx":   "the TLS connections nginx serves and opens",
	"haproxy": "the TLS connections HAProxy serves and opens",
	"openvpn": "the OpenVPN control channel",
	"gnutls":  "programs linked against GnuTLS",
	"go":      "programs built with this Go toolchain, which compiles crypto/tls into them",
	"java":    "Java programs that use the platform's TLS (JSSE)",
}

// tlsVerify is the command that shows a program's TLS stack.
var tlsVerify = map[string]string{
	"openssl": "openssl list -tls-groups",
	"curl":    "curl -V",
	"git":     `otool -L "$(git --exec-path)/git-remote-http"`,
	"python":  `python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"`,
	"nodejs":  "node -p process.versions.openssl",
	"nginx":   "nginx -V",
	"haproxy": "haproxy -vv",
	"openvpn": "openvpn --version",
	"gnutls":  "gnutls-cli --version",
	"go":      "go version",
	"java":    "java -version",
}

func tlsPrograms(c *rules.Context, osi osInfo) []tlsProgram {
	var out []tlsProgram
	var systemCurl *model.Asset
	for _, a := range c.Of(model.KindSoftware) {
		if a.Attr("name") == "curl" && a.Location.Path == "/usr/bin/curl" && a.Attr("ssl_library") != "" {
			systemCurl = a
			break
		}
	}
	for _, a := range c.Of(model.KindSoftware) {
		name := a.Attr("name")
		switch name {
		case "", "os", "openssh-client", "openssh-server":
			continue
		}
		if lib := a.Attr("ssl_library"); lib != "" {
			libName, libVersion := parseLibrary(lib)
			out = append(out, tlsProgram{asset: a, name: name, lib: lib, software: compatLibrary(libName), version: libVersion, stack: lib})
			continue
		}
		if display, ok := ownStacks[name]; ok {
			version := a.Attr("version")
			if name == "java" {
				// "1.8.0_391" is Java 8: the feature release is version_major.
				version = a.Attr("version_major")
			}
			if version != "" {
				out = append(out, tlsProgram{asset: a, name: name, software: name, version: version, stack: display + " " + a.Attr("version")})
			}
			continue
		}
		// Apple's git has no TLS library attribute. Its HTTPS helper was
		// measured to link the system libcurl, whose backend the system curl
		// reports. Nothing is claimed for any other git.
		if name == "git" && osi.macOS() && a.Location.Path == "/usr/bin/git" && systemCurl != nil {
			lib := systemCurl.Attr("ssl_library")
			libName, libVersion := parseLibrary(lib)
			out = append(out, tlsProgram{asset: a, name: name, lib: lib, software: compatLibrary(libName), version: libVersion, stack: lib, viaCurl: systemCurl})
		}
	}
	return out
}

func checkTLSLibraries(c *rules.Context) []model.Finding {
	target := c.Policy.Param("tls_target_group")
	if target == "" {
		return nil
	}
	osi := readOS(c)
	targetAlgo := model.Algorithm{Raw: target, Scheme: model.SchemeTLSGroup, Role: model.RoleSupported}
	tv := c.Classify(model.UsageKeyExchange, targetAlgo)

	var out []model.Finding
	anyCapableOpenSSL := (*tlsProgram)(nil)
	programs := tlsPrograms(c, osi)
	for i := range programs {
		p := &programs[i]
		ans := tlsCapability(c, p.lib, p.software, p.version, target)
		if !ans.known {
			continue
		}
		p.basis = ans.basis
		if ans.capable {
			if p.name == "openssl" && anyCapableOpenSSL == nil {
				anyCapableOpenSSL = p
			}
			continue
		}

		a := p.asset
		ids := []string{a.ID}
		evidence := []string{softwareLine(a)}
		switch {
		case p.viaCurl != nil:
			ids = append(ids, p.viaCurl.ID)
			evidence = append(evidence,
				"git has no TLS library of its own; its HTTPS helper git-remote-http loads libcurl. On macOS 27.2 with Apple Git 2.54.0 it was measured to link /usr/lib/libcurl.4.dylib.",
				fmt.Sprintf("TLS backend of the system curl (`%s -V`): %s. kexdoctor did not inspect this git itself; the verify command shows which libcurl it links.", p.viaCurl.Location.Path, backendText(p.viaCurl)),
			)
		case p.lib != "":
			line := "TLS library: " + p.lib
			if b := a.Attr("tls_backend"); b != "" {
				line += fmt.Sprintf(" (curl -V prints %s)", b)
			}
			if b := a.Attr("tls_backend_inactive"); b != "" {
				line += ", compiled in but not selected: " + b
			}
			if built := a.Attr("ssl_library_built"); built != "" && built != p.lib {
				line += ", built against " + built
			}
			evidence = append(evidence, line)
		}
		evidence = append(evidence, ans.basis)
		if dep := tlsDepends[p.name]; dep != "" {
			evidence = append(evidence, "depends on it: "+dep)
		}

		needs := tlsNeeds(p, target)
		fix := tlsFix(p, osi, target, needs)

		title := fmt.Sprintf("%s at %s uses %s, which has no %s TLS group", p.name, a.Location.Path, p.stack, target)
		if p.lib == "" {
			title = fmt.Sprintf("%s at %s has no %s TLS group", p.stack, a.Location.Path, target)
		}
		tags := []string{"tls", "key-exchange", "upgrade", p.name}
		if osi.macOS() {
			tags = append(tags, "macos")
		}
		out = append(out, model.Finding{
			RuleID:   "SYS-TLS-001",
			Title:    title,
			Severity: model.SeverityMedium,
			Wave:     model.WavePlan,
			Usage:    model.UsageKeyExchange,
			AssetIDs: ids,
			Location: a.Location,
			Evidence: evidence,
			Why: joinSentences(
				fmt.Sprintf("%s sets %s as the TLS key exchange group to reach (parameter tls_target_group).", capitalize(policyName(c)), target),
				fmt.Sprintf("%s cannot negotiate it, so %s uses a classical key exchange with every server, including servers that offer the group.", p.stack, p.name),
				"Traffic recorded from such connections can be decrypted later if the classical key exchange is attacked. No setting changes this; it takes a newer "+newerWhat(p)+".",
			),
			Fix:     fix,
			Sources: sources(tv.Sources, []string{srcRFC10024, srcNSAPress}),
			Tags:    tags,
		})
	}

	if f, ok := tlsCryptoPolicyFinding(c, osi, target, anyCapableOpenSSL, tv.Sources); ok {
		out = append(out, f)
	}
	return out
}

// newerWhat names the thing that has to be newer.
func newerWhat(p *tlsProgram) string {
	if p.lib == "" {
		return "version"
	}
	return "library"
}

// backendText returns curl's TLS backend as printed, or the normalized
// library when the raw text is missing.
func backendText(curl *model.Asset) string {
	if b := curl.Attr("tls_backend"); b != "" {
		return b
	}
	return curl.Attr("ssl_library")
}

// tlsNeeds says which version has the group: "OpenSSL 3.5.0 or later".
func tlsNeeds(p *tlsProgram, target string) string {
	feature := "tls-group:" + target
	if p.lib == "" {
		if since, ok := compat.FirstVersionWith(p.software, feature); ok {
			return fmt.Sprintf("%s %s or later", ownStacks[p.name], since)
		}
		return "a newer " + ownStacks[p.name]
	}
	var parts []string
	if since, ok := compat.FirstVersionWith("openssl", feature); ok {
		parts = append(parts, fmt.Sprintf("OpenSSL %s or later", since))
	}
	if p.software == "libressl" {
		if since, ok := compat.FirstVersionWith("libressl", feature); ok {
			parts = append(parts, fmt.Sprintf("LibreSSL %s or later", since))
		}
	}
	if p.software == "gnutls" {
		if since, ok := compat.FirstVersionWith("gnutls", feature); ok {
			parts = append(parts, fmt.Sprintf("GnuTLS %s or later", since))
		}
	}
	if len(parts) == 0 {
		return "a library that has " + target
	}
	return strings.Join(parts, " or ")
}

func tlsFix(p *tlsProgram, osi osInfo, target, needs string) *model.Fix {
	fix := &model.Fix{
		Summary: fmt.Sprintf("Plan a move to a %s that uses %s.", p.name, needs),
		Verify:  tlsVerify[p.name],
	}
	if p.lib == "" {
		fix.Summary = fmt.Sprintf("Plan an upgrade to %s.", needs)
	}
	switch {
	case p.lib == "":
		text := fmt.Sprintf("Upgrade to %s.", needs)
		if p.name == "go" {
			text += " Programs get the new TLS code only when they are rebuilt with the new toolchain."
		}
		fix.Steps = append(fix.Steps, model.Step{Text: text})
	case osi.macOS() && (p.name == "curl" || p.name == "git"):
		fix.Steps = append(fix.Steps,
			model.Step{Text: fmt.Sprintf("Install a second %s from Homebrew. The one in /usr/bin belongs to macOS and changes only with the operating system.", p.name), Command: "brew install " + p.name},
			model.Step{Text: fmt.Sprintf("Check which %s runs first on PATH. Programs that call %s by full path keep using the system build.", p.name, p.asset.Location.Path), Command: "command -v " + p.name},
		)
		if p.name == "git" {
			fix.Steps = append(fix.Steps, model.Step{Text: "Or use SSH remotes for Git where the server offers a post-quantum key exchange: SSH does not use this library."})
		}
		fix.Breaks = append(fix.Breaks, fmt.Sprintf("Applications that bundle or hard-code %s do not pick up the new build.", p.asset.Location.Path))
	default:
		fix.Steps = append(fix.Steps, tlsDistroSteps(p, osi, target, needs)...)
	}
	if p.name == "curl" && target == "X25519MLKEM768" {
		// Measured against a server that negotiates the group (see
		// .research/07-local-ground-truth.md): an old library fails with
		// "failed setting curves list".
		fix.Steps = append(fix.Steps, model.Step{
			Text:    "Test the result against a server that offers the group. A curl that lacks it stops with an error about the curves list.",
			Command: "curl --curves X25519MLKEM768 -sS -o /dev/null https://www.cloudflare.com/",
		})
	} else if fix.Verify != "" {
		fix.Steps = append(fix.Steps, model.Step{Text: "Check the result afterwards.", Command: fix.Verify})
	}
	fix.Breaks = append(fix.Breaks, "A newer library still negotiates classical groups with servers that lack "+target+", so those connections keep working and stay classical.")
	return fix
}

// tlsDistroSteps builds the upgrade advice for Linux and other systems from
// compat's measured distribution table.
func tlsDistroSteps(p *tlsProgram, osi osInfo, target, needs string) []model.Step {
	feature := "tls-group:" + target
	rows, current := osi.distroRows()
	var with []string
	for _, d := range rows {
		if ok, known := compat.Supports("openssl", d.OpenSSL, feature); ok && known {
			with = append(with, fmt.Sprintf("%s (OpenSSL %s)", distroLabel(d), d.OpenSSL))
		}
	}
	var steps []model.Step
	bundled := p.name == "nodejs" || p.name == "python"
	switch {
	case len(with) > 0:
		text := ""
		if current != nil && current.OpenSSL != "" {
			text = fmt.Sprintf("%s ships OpenSSL %s (measured). ", distroLabel(*current), current.OpenSSL)
		}
		text += fmt.Sprintf("Releases of this distribution measured with %s in the system OpenSSL: %s. Plan the move to one of them; the system library is not replaced by hand.", target, strings.Join(with, ", "))
		steps = append(steps, model.Step{Text: text})
	default:
		steps = append(steps, model.Step{Text: fmt.Sprintf("Move to a release of the operating system, or a build of %s, that uses %s.", p.name, needs)})
	}
	if bundled {
		steps = append(steps, model.Step{Text: fmt.Sprintf("%s can carry its own copy of the library, so a build from another source may differ from the system one. The verify command prints the library it uses.", p.name)})
	}
	return steps
}

// tlsCryptoPolicyFinding covers the Red Hat 9 family, where OpenSSL has the
// hybrid group but the system crypto policy leaves it off (measured on Rocky
// Linux 9.9 and Amazon Linux 2023).
func tlsCryptoPolicyFinding(c *rules.Context, osi osInfo, target string, openssl *tlsProgram, targetSources []string) (model.Finding, bool) {
	if openssl == nil || osi.policy == "" || target != "X25519MLKEM768" {
		return model.Finding{}, false
	}
	el9 := osi.major == "9" && (osi.id == "rhel" || osi.id == "rocky" || osi.id == "almalinux" || osi.id == "centos" || strings.Contains(" "+osi.idLike+" ", " rhel "))
	al2023 := osi.id == "amzn" && osi.major == "2023"
	if !el9 && !al2023 {
		return model.Finding{}, false
	}
	parts := strings.Split(osi.policy, ":")
	base := strings.ToUpper(parts[0])
	if base != "DEFAULT" && base != "FUTURE" && base != "LEGACY" {
		return model.Finding{}, false // FIPS and custom policies were not measured
	}
	for _, sub := range parts[1:] {
		if strings.Contains(strings.ToUpper(sub), "PQ") {
			return model.Finding{}, false // PQ is on, or NO-PQ/TEST-PQ was chosen on purpose
		}
	}

	o := openssl.asset
	evidence := []string{
		fmt.Sprintf("system crypto policy: %s (from %s)", osi.policy, orText(osi.asset.Attr("crypto_policy_source"), "the os asset")),
		softwareLine(o),
		"the library has the group: " + openssl.basis,
		"measured on Rocky Linux 9.9 and Amazon Linux 2023: under policy DEFAULT, openssl s_client negotiated X25519 with a server that offers the hybrid; after `update-crypto-policies --set DEFAULT:PQ` it negotiated X25519MLKEM768",
	}
	fix := &model.Fix{
		Summary: "Add the PQ subpolicy to the system crypto policy.",
		Breaks: []string{
			"The policy applies to the whole system: every program that follows it changes its TLS defaults, and ssh and sshd get mlkem768x25519-sha256 as first key exchange.",
			"Running services keep the old settings until they are restarted.",
		},
		Verify: "update-crypto-policies --show",
	}
	if osi.policy == "DEFAULT" {
		fix.Steps = []model.Step{
			{Text: "As root, switch the policy. The command prints the new policy and a note about restarting.", Command: "update-crypto-policies --set DEFAULT:PQ"},
			{Text: "Restart the services that use TLS or SSH, or reboot."},
			{Text: "Confirm the policy.", Command: "update-crypto-policies --show"},
		}
	} else {
		fix.Steps = []model.Step{
			{Text: fmt.Sprintf("The measured command is `update-crypto-policies --set DEFAULT:PQ`. It would replace the current policy %s. kexdoctor has no measurement of %s combined with PQ: read crypto-policies(7) and decide which policy to set.", osi.policy, osi.policy)},
			{Text: "After changing it, confirm the policy.", Command: "update-crypto-policies --show"},
		}
	}
	return model.Finding{
		RuleID:   "SYS-TLS-001",
		Title:    fmt.Sprintf("System crypto policy %s leaves %s off although %s has it", osi.policy, target, openssl.stack),
		Severity: model.SeverityMedium,
		Wave:     model.WaveNow,
		Usage:    model.UsageKeyExchange,
		AssetIDs: []string{osi.asset.ID, o.ID},
		Location: osi.asset.Location,
		Evidence: evidence,
		Why: joinSentences(
			fmt.Sprintf("%s sets %s as the TLS key exchange group to reach (parameter tls_target_group).", capitalize(policyName(c)), target),
			"On this release the installed OpenSSL can negotiate it, but the system crypto policy does not enable it, so programs that follow the policy use a classical key exchange.",
			"Traffic recorded from such connections can be decrypted later if the classical key exchange is attacked.",
		),
		Fix:     fix,
		Sources: sources(targetSources, []string{srcRFC10024, srcNSAPress}),
		Tags:    []string{"tls", "key-exchange", "crypto-policy", "rhel"},
	}, true
}

func orText(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
