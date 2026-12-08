#!/bin/sh
# Regenerates the key fixtures used by the sshwire tests.
#
# Everything this script writes is throwaway test material: the private keys
# protect nothing and the passphrase is the string "kexdoctor-test". Tests
# never run ssh-keygen; they read the files and the *.golden outputs recorded
# here, so the fixtures only need regenerating when a new format is added.
#
# usage:
#   generate.sh openssh OUTDIR   keys and certificates from the ssh-keygen on PATH
#   generate.sh dsa     OUTDIR   DSA keys, from an ssh-keygen older than 10.0
#   generate.sh openssl OUTDIR   PEM and PKCS#8 files from openssl (3.5 or later)
#   generate.sh putty   OUTDIR   PuTTY .ppk files from puttygen (0.75 or later)
#
# The committed directories were produced with:
#   openssh-10.5/  generate.sh openssh, macOS, OpenSSH_10.5p1 LibreSSL 3.3.6
#   openssh-10.6/  generate.sh openssh, alpine:latest, OpenSSH_10.6p2
#   openssh-9.3/   generate.sh dsa,     alpine:3.18, OpenSSH_9.3p2
#   openssl-3.5/   generate.sh openssl, alpine:latest, OpenSSL 3.5.10
#   putty-0.85/    generate.sh putty,   alpine:latest, PuTTY 0.85
set -eu

MODE=${1:?mode}
OUT=${2:?output directory}
COMMENT=kexdoctor-test-fixture
PASS=kexdoctor-test
export TZ=UTC

mkdir -p "$OUT"
cd "$OUT"

kg() { ssh-keygen -q -C "$COMMENT" "$@"; }

# try runs a command that this version of the tool may not support.
try() { "$@" 2>/dev/null || echo "skipped: $*" >&2; }

# manifest records what InspectPrivateKey must report for a private key file.
# Columns: file, format, encrypted, cipher, kdf, rounds, then either the
# public key file whose fingerprint must match, or "-" followed by the
# expected key type and size when the format does not hold the whole public
# key ("- - 0" when it reveals nothing).
manifest() {
	[ -f "$1" ] || return 0
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "${8:--}" "${9:-0}" >>private.golden
}

record_fingerprints() {
	: >fingerprints.golden
	for f in *.pub; do
		printf '%s\t%s\n' "$f" "$(ssh-keygen -l -f "$f")" >>fingerprints.golden
	done
}

record_certs() {
	: >certs.golden
	for f in *-cert.pub; do
		[ -f "$f" ] || continue
		echo "=== $f" >>certs.golden
		ssh-keygen -L -f "$f" | sed 1d >>certs.golden
	done
}

# sign KEYFILE CERTNAME ARGS... copies KEYFILE.pub to CERTNAME.pub and signs it.
sign() {
	key=$1
	name=$2
	shift 2
	[ -f "$key.pub" ] || return 0
	cp "$key.pub" "$name.pub"
	try ssh-keygen -q "$@" "$name.pub"
	rm -f "$name.pub"
}

gen_openssh() {
	: >private.golden

	kg -N '' -t ed25519 -f id_ed25519
	kg -N '' -t ecdsa -b 256 -f id_ecdsa_256
	kg -N '' -t ecdsa -b 384 -f id_ecdsa_384
	kg -N '' -t ecdsa -b 521 -f id_ecdsa_521
	kg -N '' -t rsa -b 2048 -f id_rsa_2048
	kg -N '' -t rsa -b 3072 -f id_rsa_3072
	kg -N '' -t rsa -b 4096 -f id_rsa_4096
	try kg -N '' -t rsa -b 1024 -f id_rsa_1024
	try kg -N '' -t mldsa44-ed25519 -f id_mldsa44_ed25519
	for k in ed25519 ecdsa_256 ecdsa_384 ecdsa_521 rsa_2048 rsa_3072 rsa_4096 rsa_1024 mldsa44_ed25519; do
		manifest "id_$k" openssh-key-v1 no - - 0 "id_$k.pub"
	done

	# Passphrase-protected, new format: default cipher, then a chosen one.
	kg -N "$PASS" -a 20 -t ed25519 -f id_ed25519_enc
	manifest id_ed25519_enc openssh-key-v1 yes aes256-ctr bcrypt 20 id_ed25519_enc.pub
	kg -N "$PASS" -a 17 -Z aes256-gcm@openssh.com -t ecdsa -b 256 -f id_ecdsa_256_enc_gcm
	manifest id_ecdsa_256_enc_gcm openssh-key-v1 yes aes256-gcm@openssh.com bcrypt 17 id_ecdsa_256_enc_gcm.pub

	# Legacy PEM ("-m PEM"): PKCS#1 for RSA, SEC1 for ECDSA.
	kg -N '' -m PEM -t rsa -b 2048 -f id_rsa_2048_pem
	manifest id_rsa_2048_pem pem-rsa no - - 0 id_rsa_2048_pem.pub
	kg -N '' -m PEM -t ecdsa -b 256 -f id_ecdsa_256_pem
	manifest id_ecdsa_256_pem pem-ec no - - 0 id_ecdsa_256_pem.pub
	kg -N '' -m PEM -t ecdsa -b 384 -f id_ecdsa_384_pem
	manifest id_ecdsa_384_pem pem-ec no - - 0 id_ecdsa_384_pem.pub
	kg -N '' -m PEM -t ecdsa -b 521 -f id_ecdsa_521_pem
	manifest id_ecdsa_521_pem pem-ec no - - 0 id_ecdsa_521_pem.pub
	kg -N "$PASS" -m PEM -t rsa -b 2048 -f id_rsa_2048_pem_enc
	manifest id_rsa_2048_pem_enc pem-rsa yes aes-128-cbc evp-bytestokey-md5 1 -
	kg -N "$PASS" -m PEM -t ecdsa -b 256 -f id_ecdsa_256_pem_enc
	manifest id_ecdsa_256_pem_enc pem-ec yes aes-128-cbc evp-bytestokey-md5 1 -

	# PKCS#8 ("-m PKCS8"). The encrypted variants are recorded by the openssl
	# mode, where the parameters are chosen explicitly.
	kg -N '' -m PKCS8 -t rsa -b 2048 -f id_rsa_2048_pkcs8
	manifest id_rsa_2048_pkcs8 pkcs8 no - - 0 id_rsa_2048_pkcs8.pub
	kg -N '' -m PKCS8 -t ecdsa -b 256 -f id_ecdsa_256_pkcs8
	manifest id_ecdsa_256_pkcs8 pkcs8 no - - 0 id_ecdsa_256_pkcs8.pub
	try kg -N '' -m PKCS8 -t ed25519 -f id_ed25519_pkcs8
	[ -s id_ed25519_pkcs8 ] || rm -f id_ed25519_pkcs8 id_ed25519_pkcs8.pub
	manifest id_ed25519_pkcs8 pkcs8 no - - 0 - ssh-ed25519 256

	# Security-key public keys. No authenticator is attached, so the blobs are
	# assembled by hand (OpenSSH PROTOCOL.u2f) from ordinary public keys: the
	# same point or key bytes followed by the application string "ssh:".
	if command -v python3 >/dev/null 2>&1; then
		python3 - "$COMMENT" <<'PY'
import base64, struct, sys

def s(b):
    return struct.pack(">I", len(b)) + b

def fields(path):
    blob = base64.b64decode(open(path).read().split()[1])
    out, off = [], 0
    while off < len(blob):
        (n,) = struct.unpack(">I", blob[off:off + 4])
        out.append(blob[off + 4:off + 4 + n])
        off += 4 + n
    return out

comment = sys.argv[1]
_, curve, q = fields("id_ecdsa_256.pub")
name = b"sk-ecdsa-sha2-nistp256@openssh.com"
blob = s(name) + s(curve) + s(q) + s(b"ssh:")
open("sk_ecdsa.pub", "w").write("%s %s %s\n" % (name.decode(), base64.b64encode(blob).decode(), comment))
_, pk = fields("id_ed25519.pub")
name = b"sk-ssh-ed25519@openssh.com"
blob = s(name) + s(pk) + s(b"ssh:")
open("sk_ed25519.pub", "w").write("%s %s %s\n" % (name.decode(), base64.b64encode(blob).decode(), comment))
PY
	fi

	# Certificate authorities and certificates (PROTOCOL.certkeys). Validity
	# is fixed so the golden values do not depend on when this ran.
	ssh-keygen -q -C "$COMMENT-ca" -N '' -t ed25519 -f ca_ed25519
	ssh-keygen -q -C "$COMMENT-ca" -N '' -t rsa -b 3072 -f ca_rsa
	ssh-keygen -q -C "$COMMENT-ca" -N '' -t ecdsa -b 384 -f ca_ecdsa_384
	try ssh-keygen -q -C "$COMMENT-ca" -N '' -t mldsa44-ed25519 -f ca_mldsa44_ed25519
	for k in ed25519 rsa ecdsa_384 mldsa44_ed25519; do
		manifest "ca_$k" openssh-key-v1 no - - 0 "ca_$k.pub"
	done
	V=20260101000000:20270101000000
	sign id_ed25519 user_ed25519_by_ed25519 -s ca_ed25519 -I kexdoctor-test-user -n alice,bob -z 42 -V $V
	sign id_ed25519 user_ed25519_by_rsa_sha512 -s ca_rsa -I kexdoctor-test-user -n alice -z 1 -V $V
	sign id_ed25519 user_ed25519_by_rsa_sha256 -s ca_rsa -t rsa-sha2-256 -I kexdoctor-test-user -n alice -z 2 -V $V
	sign id_ed25519 user_ed25519_by_rsa_sha1 -s ca_rsa -t ssh-rsa -I kexdoctor-test-user -n alice -z 3 -V $V
	sign id_ed25519 user_ed25519_by_ecdsa -s ca_ecdsa_384 -I kexdoctor-test-user -n alice -z 4 -V $V
	sign id_ed25519 user_ed25519_forever -s ca_ed25519 -I "kexdoctor test, no expiry"
	sign id_rsa_2048 user_rsa_by_ed25519 -s ca_ed25519 -I kexdoctor-test-user -n alice -z 5 -V $V
	sign id_ecdsa_256 host_ecdsa_by_ed25519 -s ca_ed25519 -h -I kexdoctor-test-host -n host.example.com,10.0.0.1 -z 6 -V $V
	sign id_ecdsa_521 host_ecdsa_521_by_rsa -s ca_rsa -h -I kexdoctor-test-host -n host.example.com -z 7 -V $V
	sign sk_ed25519 user_sk_ed25519_by_ed25519 -s ca_ed25519 -I kexdoctor-test-user -n alice -z 9 -V $V
	sign sk_ecdsa user_sk_ecdsa_by_ed25519 -s ca_ed25519 -I kexdoctor-test-user -n alice -z 10 -V $V
	if [ -f ca_mldsa44_ed25519 ]; then
		sign id_ed25519 user_ed25519_by_mldsa -s ca_mldsa44_ed25519 -I kexdoctor-test-user -n alice -z 11 -V $V
		sign id_mldsa44_ed25519 user_mldsa_by_mldsa -s ca_mldsa44_ed25519 -I kexdoctor-test-user -n alice -z 12 -V $V
		sign id_mldsa44_ed25519 host_mldsa_by_ed25519 -s ca_ed25519 -h -I kexdoctor-test-host -n host.example.com -z 13 -V $V
	fi

	# The same public keys in the RFC 4716 form, and a known_hosts file run
	# through "ssh-keygen -H" for real hashed host names.
	# ssh-keygen puts the local user and host name in the Comment header;
	# replace it so the fixture does not carry them.
	for k in id_ed25519 id_rsa_2048; do
		ssh-keygen -e -f "$k.pub" | sed "s/^Comment: .*/Comment: \"$COMMENT\"/" >"$k.rfc4716"
	done
	{
		printf 'host.example.com,192.0.2.10 %s\n' "$(cut -d' ' -f1,2 id_ed25519.pub)"
		printf '[host.example.com]:2222 %s\n' "$(cut -d' ' -f1,2 id_ecdsa_256.pub)"
	} >known_hosts_hashed
	ssh-keygen -q -H -f known_hosts_hashed >/dev/null 2>&1
	rm -f known_hosts_hashed.old

	record_fingerprints
	record_certs
	sort -o private.golden private.golden
	(ssh -V 2>&1 || true) >version.txt
}

# DSA was removed from OpenSSH 10.0, so these come from an older release.
gen_dsa() {
	: >private.golden
	kg -N '' -t dsa -f id_dsa
	manifest id_dsa openssh-key-v1 no - - 0 id_dsa.pub
	kg -N '' -m PEM -t dsa -f id_dsa_pem
	manifest id_dsa_pem pem-dsa no - - 0 id_dsa_pem.pub
	kg -N "$PASS" -m PEM -t dsa -f id_dsa_pem_enc
	manifest id_dsa_pem_enc pem-dsa yes aes-128-cbc evp-bytestokey-md5 1 -
	ssh-keygen -q -C "$COMMENT-ca" -N '' -t ed25519 -f ca_ed25519
	ssh-keygen -q -C "$COMMENT-ca" -N '' -t dsa -f ca_dsa
	manifest ca_ed25519 openssh-key-v1 no - - 0 ca_ed25519.pub
	manifest ca_dsa openssh-key-v1 no - - 0 ca_dsa.pub
	V=20260101000000:20270101000000
	sign id_dsa user_dsa_by_ed25519 -s ca_ed25519 -I kexdoctor-test-user -n alice -z 8 -V $V
	sign ca_ed25519 user_ed25519_by_dsa -s ca_dsa -I kexdoctor-test-user -n alice -z 14 -V $V
	record_fingerprints
	record_certs
	sort -o private.golden private.golden
	(ssh -V 2>&1 || true) >version.txt
}

gen_openssl() {
	: >private.golden
	P="pass:$PASS"

	# RSA in PKCS#1 and PKCS#8, and PKCS#8 under each encryption scheme a
	# current openssl writes.
	openssl genrsa -traditional -out rsa_2048_pkcs1.pem 2048 2>/dev/null
	manifest rsa_2048_pkcs1.pem pem-rsa no - - 0 rsa_2048_pkcs1.pem.pub
	openssl pkcs8 -topk8 -nocrypt -in rsa_2048_pkcs1.pem -out rsa_2048_pkcs8.pem
	manifest rsa_2048_pkcs8.pem pkcs8 no - - 0 rsa_2048_pkcs1.pem.pub
	openssl pkcs8 -topk8 -in rsa_2048_pkcs1.pem -passout "$P" -v2 aes-256-cbc -iter 4096 -out rsa_2048_pkcs8_pbkdf2_aes256.pem
	manifest rsa_2048_pkcs8_pbkdf2_aes256.pem pkcs8-encrypted yes aes-256-cbc pbkdf2-hmac-sha256 4096 -
	openssl pkcs8 -topk8 -in rsa_2048_pkcs1.pem -passout "$P" -v2 aes-128-cbc -v2prf hmacWithSHA1 -iter 2048 -out rsa_2048_pkcs8_pbkdf2_sha1_aes128.pem
	manifest rsa_2048_pkcs8_pbkdf2_sha1_aes128.pem pkcs8-encrypted yes aes-128-cbc pbkdf2-hmac-sha1 2048 -
	openssl pkcs8 -topk8 -in rsa_2048_pkcs1.pem -passout "$P" -scrypt -scrypt_N 1024 -out rsa_2048_pkcs8_scrypt.pem
	manifest rsa_2048_pkcs8_scrypt.pem pkcs8-encrypted yes aes-256-cbc scrypt 1024 -
	try openssl pkcs8 -topk8 -in rsa_2048_pkcs1.pem -passout "$P" -v1 PBE-SHA1-3DES -iter 2048 -out rsa_2048_pkcs8_pbe_sha1_3des.pem
	[ -s rsa_2048_pkcs8_pbe_sha1_3des.pem ] || rm -f rsa_2048_pkcs8_pbe_sha1_3des.pem
	manifest rsa_2048_pkcs8_pbe_sha1_3des.pem pkcs8-encrypted yes des-ede3-cbc pkcs12-sha1 2048 -
	openssl rsa -traditional -in rsa_2048_pkcs1.pem -aes-256-cbc -passout "$P" -out rsa_2048_pkcs1_aes256.pem 2>/dev/null
	manifest rsa_2048_pkcs1_aes256.pem pem-rsa yes aes-256-cbc evp-bytestokey-md5 1 -

	# EC: "ecparam -genkey" writes an EC PARAMETERS block before the key.
	openssl ecparam -name prime256v1 -genkey -out ec_p256_with_params.pem
	manifest ec_p256_with_params.pem pem-ec no - - 0 ec_p256_with_params.pem.pub
	openssl ecparam -name secp384r1 -genkey -noout -out ec_p384_sec1.pem
	manifest ec_p384_sec1.pem pem-ec no - - 0 ec_p384_sec1.pem.pub
	openssl pkcs8 -topk8 -nocrypt -in ec_p384_sec1.pem -out ec_p384_pkcs8.pem
	manifest ec_p384_pkcs8.pem pkcs8 no - - 0 ec_p384_sec1.pem.pub
	openssl ecparam -name secp521r1 -genkey -noout -out ec_p521_sec1.pem
	manifest ec_p521_sec1.pem pem-ec no - - 0 ec_p521_sec1.pem.pub
	# A curve SSH has no name for.
	openssl ecparam -name secp256k1 -genkey -noout -out ec_secp256k1_sec1.pem
	manifest ec_secp256k1_sec1.pem pem-ec no - - 0 - ecdsa-sha2-1.3.132.0.10 0
	openssl pkcs8 -topk8 -nocrypt -in ec_secp256k1_sec1.pem -out ec_secp256k1_pkcs8.pem
	manifest ec_secp256k1_pkcs8.pem pkcs8 no - - 0 - ecdsa-sha2-1.3.132.0.10 0

	# DSA, traditional and PKCS#8.
	openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 -out dsa_params.tmp 2>/dev/null
	openssl genpkey -paramfile dsa_params.tmp -out dsa_2048_pkcs8.pem
	rm -f dsa_params.tmp
	manifest dsa_2048_pkcs8.pem pkcs8 no - - 0 - ssh-dss 2048
	openssl pkey -traditional -in dsa_2048_pkcs8.pem -out dsa_2048_trad.pem
	manifest dsa_2048_trad.pem pem-dsa no - - 0 - ssh-dss 2048

	# Algorithms whose PKCS#8 form does not carry the public key.
	openssl genpkey -algorithm ed25519 -out ed25519_pkcs8.pem
	manifest ed25519_pkcs8.pem pkcs8 no - - 0 - ssh-ed25519 256
	openssl genpkey -algorithm ed448 -out ed448_pkcs8.pem
	manifest ed448_pkcs8.pem pkcs8 no - - 0 - ssh-ed448 448
	try openssl genpkey -algorithm ML-DSA-65 -out mldsa65_pkcs8.pem
	[ -s mldsa65_pkcs8.pem ] || rm -f mldsa65_pkcs8.pem
	manifest mldsa65_pkcs8.pem pkcs8 no - - 0 -

	# Public halves, written by ssh-keygen so the golden fingerprints come from
	# OpenSSH and not from this package.
	for f in rsa_2048_pkcs1.pem ec_p256_with_params.pem ec_p384_sec1.pem ec_p521_sec1.pem; do
		ssh-keygen -y -f "$f" >"$f.pub"
	done
	record_fingerprints
	sort -o private.golden private.golden
	openssl version >version.txt
}

gen_putty() {
	: >private.golden
	printf '%s' "$PASS" >pass.tmp
	kg -N '' -t ed25519 -f src_ed25519
	kg -N '' -t rsa -b 2048 -f src_rsa
	kg -N '' -t ecdsa -b 384 -f src_ecdsa
	for k in ed25519 rsa ecdsa; do
		puttygen "src_$k" -O private -o "${k}_v3.ppk" --ppk-param version=3
		manifest "${k}_v3.ppk" putty-ppk-3 no - - 0 "$k.pub"
		puttygen "src_$k" -O private -o "${k}_v2.ppk" --ppk-param version=2
		manifest "${k}_v2.ppk" putty-ppk-2 no - - 0 "$k.pub"
		mv "src_$k.pub" "$k.pub"
		: >"src_$k.keep"
	done
	puttygen src_ed25519 -O private -o ed25519_v3_enc.ppk --new-passphrase pass.tmp \
		--ppk-param version=3,kdf=argon2id,memory=1024,passes=5,parallelism=1
	manifest ed25519_v3_enc.ppk putty-ppk-3 yes aes256-cbc argon2id 5 ed25519.pub
	puttygen src_rsa -O private -o rsa_v2_enc.ppk --new-passphrase pass.tmp --ppk-param version=2
	manifest rsa_v2_enc.ppk putty-ppk-2 yes aes256-cbc ppk2-sha1 1 rsa.pub
	rm -f pass.tmp src_ed25519 src_rsa src_ecdsa ./*.keep
	record_fingerprints
	sort -o private.golden private.golden
	puttygen --version | head -1 >version.txt
}

case "$MODE" in
openssh) gen_openssh ;;
dsa) gen_dsa ;;
openssl) gen_openssl ;;
putty) gen_putty ;;
*)
	echo "unknown mode $MODE" >&2
	exit 2
	;;
esac
