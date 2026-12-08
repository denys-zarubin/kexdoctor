#!/bin/sh
# kexdoctor remote collector.
#
# Read this before you run it. It changes nothing on this machine: it writes
# no file, creates no temporary file, installs nothing and starts no service.
# It prints a text bundle on standard output and exits.
#
# What it prints: the output of read-only version and configuration queries
# (ssh -V, ssh -Q, ssh -G, sshd -G/-T, openssl version, ...) and the content
# of public configuration files (sshd_config, ssh_config, host public keys,
# authorized_keys, server certificates).
#
# What it never prints: private keys, known_hosts, shell history, environment
# variables, the host name. A file that contains the words "PRIVATE KEY" is
# skipped whatever its name. WireGuard configuration is rewritten here, on
# this machine, so that the values of PrivateKey and PresharedKey are replaced
# by "(set)" before anything is printed; the keys printed by `wg show` are
# replaced the same way inside the pipe.
#
# Format: "@@KXD1 <kind> <exit-code> <byte-length> <name>", then exactly
# byte-length bytes, then a newline. The first line is "@@KXD1 begin <unix
# time> -" and the last is "@@KXD1 end", so a cut-off bundle is detected.
#
# Works with dash, busybox ash and bash. No bashisms.

set -u

LC_ALL=C
LANG=C
export LC_ALL LANG
# sshd, nginx and friends live in sbin, which is not on an ordinary user's PATH.
PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"
export PATH

MAGIC='@@KXD1'
MAX_FILE=1048576 # bytes; larger files are skipped
MAX_CERT=65536   # bytes; larger certificate files are skipped
MAX_CERTS=200    # certificate files at most
NL='
'
SEEN="$NL"  # files already printed, newline separated
PATHS="$NL" # programs whose location was already printed
HOME_DIR=${HOME:-}
USER_ID=$(id -u 2>/dev/null) || USER_ID=''
ZERO_KEY='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

have() {
	command -v "$1" >/dev/null 2>&1
}

# A query that hangs must not hang the collection. timeout(1) is not POSIX,
# so it is used only where it exists and accepts this form.
TMO=''
if have timeout && timeout 10 true >/dev/null 2>&1; then
	TMO='timeout 10'
fi

# emit KIND EXIT NAME BODY
emit() {
	case $3 in
	*"$NL"*) return 1 ;;
	esac
	emit_len=$(printf '%s' "$4" | wc -c) || return 1
	printf '%s %s %s %s %s\n' "$MAGIC" "$1" "$2" "$((emit_len))" "$3"
	printf '%s\n' "$4"
}

# run_n LINES PROGRAM [ARG...]
# Prints what a read-only query writes to standard output (the first LINES
# lines, or all of it when LINES is 0), its exit status, and what it writes
# to standard error. The query runs twice because the two streams cannot be
# kept apart in one run without a temporary file.
run_n() {
	run_lines=$1
	shift
	have "$1" || return 0
	# shellcheck disable=SC2086 # TMO is two words on purpose
	run_out=$(
		$TMO "$@" 2>/dev/null </dev/null
		run_rc=$?
		printf x
		exit "$run_rc"
	)
	run_rc=$?
	run_out=${run_out%x}
	if [ "$run_lines" -gt 0 ]; then
		run_out=$(printf '%s' "$run_out" | sed "${run_lines}q")
	fi
	emit cmd "$run_rc" "$*" "$run_out"
	# shellcheck disable=SC2086
	run_err=$($TMO "$@" 2>&1 >/dev/null </dev/null)
	if [ -n "$run_err" ]; then
		emit err "$run_rc" "$*" "$run_err"
	fi
	case $PATHS in
	*"$NL$1$NL"*) ;;
	*)
		PATHS="$PATHS$1$NL"
		emit meta 0 "path $1" "$(command -v "$1")"
		;;
	esac
	return 0
}

run() {
	run_n 0 "$@"
}

# emit_file PATH [MAXBYTES]
# Prints a readable regular file once. Returns 1 when it printed nothing.
emit_file() {
	ef_path=$1
	ef_max=${2:-$MAX_FILE}
	case $ef_path in
	/*) ;;
	*) return 1 ;;
	esac
	case $ef_path in
	*"$NL"* | */../* | */.. | */./* | */. | *//*) return 1 ;;
	esac
	case $SEEN in
	*"$NL$ef_path$NL"*) return 1 ;;
	esac
	[ -f "$ef_path" ] && [ -r "$ef_path" ] || return 1
	ef_size=$(wc -c <"$ef_path" 2>/dev/null) || return 1
	[ "$((ef_size))" -le "$ef_max" ] || return 1
	ef_body=$(
		cat "$ef_path" 2>/dev/null
		ef_rc=$?
		printf x
		exit "$ef_rc"
	) || return 1
	ef_body=${ef_body%x}
	# The check is made on the very bytes that would be printed.
	case $ef_body in
	*'PRIVATE KEY'*) return 1 ;;
	esac
	SEEN="$SEEN$ef_path$NL"
	emit file 0 "$ef_path" "$ef_body"
}

# emit_includes CONFIG
# Prints the files an ssh_config or sshd_config names with Include, one level
# deep. Relative names are relative to /etc/ssh (ssh_config(5)). Only files
# under /etc are followed.
emit_includes() {
	[ -f "$1" ] && [ -r "$1" ] || return 0
	inc_pats=$(awk 'tolower($1) == "include" { for (i = 2; i <= NF; i++) print $i }' "$1" 2>/dev/null) || return 0
	set -f
	for inc_pat in $inc_pats; do
		set +f
		inc_pat=${inc_pat#\"}
		inc_pat=${inc_pat%\"}
		case $inc_pat in
		/etc/*) ;;
		/* | "~"* | "") inc_pat='' ;;
		*) inc_pat=/etc/ssh/$inc_pat ;;
		esac
		for inc_file in $inc_pat; do
			emit_file "$inc_file"
		done
		set -f
	done
	set +f
	return 0
}

collect_programs() {
	run ssh -V
	for q in kex key sig cipher mac; do
		run ssh -Q "$q"
	done
	run ssh -G kexdoctor-default-scope.invalid
	run ssh -F /dev/null -G kexdoctor-default-scope.invalid

	run sshd -V
	# sshd -G (OpenSSH 9.3) only parses the files. sshd -T also needs the
	# host keys, so it works for root only; it is tried when -G did not work.
	run sshd -G
	if have sshd && [ "${run_rc:-1}" -ne 0 ]; then
		run sshd -T
	fi

	run openssl version
	run openssl list -kem-algorithms
	run openssl list -signature-algorithms
	run openssl list -tls-groups

	run uname -sr
	run update-crypto-policies --show
	run tailscale version
	run wg --version
	run_n 12 gpg --version
	run nginx -V
	run apache2 -v
	run httpd -v
	run caddy version
	run_n 80 haproxy -vv
	run curl -V
	run git --version
}

collect_system_files() {
	emit_file /etc/os-release || emit_file /usr/lib/os-release

	emit_file /etc/ssh/sshd_config
	for f in /etc/ssh/sshd_config.d/*.conf; do
		emit_file "$f"
	done
	emit_file /etc/ssh/ssh_config
	for f in /etc/ssh/ssh_config.d/*.conf; do
		emit_file "$f"
	done
	for f in /etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
		emit_includes "$f"
	done
	for f in /etc/ssh/ssh_host_*_key.pub; do
		emit_file "$f"
	done

	emit_file /etc/crypto-policies/state/current
	emit_file /etc/crypto-policies/config
	for f in /etc/crypto-policies/back-ends/openssh*.config; do
		emit_file "$f"
	done
	return 0
}

# authorized_keys of the invoking user, and of every account when root.
# known_hosts is not collected: it lists where this machine connects to.
collect_authorized_keys() {
	if [ -n "$HOME_DIR" ]; then
		emit_file "$HOME_DIR/.ssh/authorized_keys"
		emit_file "$HOME_DIR/.ssh/authorized_keys2"
	fi
	[ "$USER_ID" = 0 ] || return 0
	[ -r /etc/passwd ] || return 0
	while IFS=: read -r pw_name pw_pass pw_uid pw_gid pw_gecos pw_home pw_shell; do
		case $pw_home in
		/ | "") continue ;;
		/*) emit_file "$pw_home/.ssh/authorized_keys" ;;
		esac
	done </etc/passwd
	: "${pw_name:-}${pw_pass:-}${pw_uid:-}${pw_gid:-}${pw_gecos:-}${pw_shell:-}"
	return 0
}

# Server certificates: files of at most 64 KiB that contain a certificate and
# no private key. Symbolic links to files are followed (certbot's live
# directory is made of them); links to directories are not.
collect_certificates() {
	set --
	for d in /etc/letsencrypt/live /etc/nginx /etc/apache2 /etc/httpd /etc/caddy /etc/haproxy /etc/pki/tls/certs; do
		if [ -d "$d" ]; then
			set -- "$@" "$d"
		fi
	done
	[ $# -gt 0 ] || return 0
	# -size counts 512-byte blocks: -129 is "at most 64 KiB".
	find "$@" \( -type f -o -type l \) -size -129 2>/dev/null | sort | {
		cert_n=0
		while IFS= read -r cert; do
			[ "$cert_n" -lt "$MAX_CERTS" ] || break
			case ${cert##*/} in
			ca-bundle* | ca-certificates* | tls-ca-bundle* | *.trust.crt) continue ;;
			esac
			[ -f "$cert" ] || continue
			grep -q 'BEGIN CERTIFICATE' "$cert" 2>/dev/null || continue
			if emit_file "$cert" "$MAX_CERT"; then
				cert_n=$((cert_n + 1))
			fi
		done
	}
	return 0
}

# redact_wg_conf rewrites a wg-quick configuration on standard input. Only
# section headers and settings known to hold no secret pass through. Comments
# are dropped (they often hold an old key), hook commands are replaced (they
# can embed one), and any setting not in the list has its value replaced.
redact_wg_conf() {
	awk -v zero="$ZERO_KEY" '
	{
		sub(/#.*/, "")
		sub(/^[ \t]+/, "")
		sub(/[ \t\r]+$/, "")
	}
	$0 == "" { next }
	/^\[/ {
		low = tolower($0)
		if (low == "[interface]") print "[Interface]"
		else if (low == "[peer]") print "[Peer]"
		next
	}
	{
		eq = index($0, "=")
		if (eq == 0) next
		key = substr($0, 1, eq - 1)
		val = substr($0, eq + 1)
		sub(/[ \t]+$/, "", key)
		sub(/^[ \t]+/, "", val)
		if (key !~ /^[A-Za-z]+$/) next
		k = tolower(key)
		if (k == "privatekey") {
			if (val != "") val = "(set)"
		} else if (k == "presharedkey") {
			# The all-zero key means "no preshared key" and is no secret.
			if (val != "" && val != zero) val = "(set)"
		} else if (k == "preup" || k == "postup" || k == "predown" || k == "postdown") {
			if (tolower(val) ~ /preshared-key/) val = "(set preshared-key)"
			else val = "(set)"
		} else if (k == "address" || k == "listenport" || k == "dns" || k == "mtu" || k == "table" || k == "fwmark" || k == "saveconfig" || k == "publickey" || k == "allowedips" || k == "endpoint" || k == "persistentkeepalive") {
			# public: printed as it is
		} else {
			val = "(redacted)"
		}
		print key " = " val
	}'
}

# redact_wg_dump rewrites `wg show all dump`: field 2 of an interface line
# (private key) and field 3 of a peer line (preshared key) become "(set)" or
# stay "(none)". Lines of any other shape are dropped. The exit status of wg
# travels through the pipe as a last line "#rc N".
redact_wg_dump() {
	awk -F '\t' '
	BEGIN { OFS = "\t"; rc = "#rc 1" }
	/^#rc / { rc = $0; next }
	NF == 5 { if ($2 != "(none)") $2 = "(set)"; print; next }
	NF == 9 { if ($3 != "(none)") $3 = "(set)"; print; next }
	END { print rc }'
}

collect_wireguard() {
	for f in /etc/wireguard/*.conf; do
		[ -f "$f" ] && [ -r "$f" ] || continue
		wg_conf=$(redact_wg_conf <"$f" 2>/dev/null) || continue
		emit file 0 "$f" "$wg_conf$NL"
	done

	have wg || return 0
	# shellcheck disable=SC2086
	wg_out=$({
		$TMO wg show all dump 2>/dev/null </dev/null
		printf '\n#rc %s\n' "$?"
	} | redact_wg_dump)
	wg_rc=${wg_out##*"#rc "}
	case $wg_rc in
	"" | *[!0-9]*) wg_rc=1 ;;
	esac
	emit cmd "$wg_rc" "wg show all dump" "${wg_out%"#rc "*}"
	# Standard error only; standard output, which holds the keys, is discarded.
	# shellcheck disable=SC2086
	wg_err=$($TMO wg show all dump 2>&1 >/dev/null </dev/null)
	if [ -n "$wg_err" ]; then
		emit err "$wg_rc" "wg show all dump" "$wg_err"
	fi
	return 0
}

printf '%s begin %s -\n' "$MAGIC" "$(date +%s)"
emit meta 0 home "$HOME_DIR"
emit meta 0 uid "$USER_ID"
collect_programs
collect_system_files
collect_authorized_keys
collect_certificates
collect_wireguard
printf '%s end\n' "$MAGIC"
