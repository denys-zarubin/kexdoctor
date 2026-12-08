// Package gpgscan is the "gpg" scanner: the OpenPGP keys known to the local
// GnuPG, and what the installed GnuPG is able to do.
//
// It emits two kinds of asset. Everything below is what a rule can rely on.
//
// # What is run
//
// The scanner uses the first of gpg and gpg2 that is installed and runs at
// most three commands, all through scan.Env.Exec:
//
//	gpg --batch --no-tty --version
//	gpg --batch --no-tty --no-auto-key-locate --no-auto-check-trustdb --trust-model always --with-colons --fixed-list-mode --with-fingerprint --with-fingerprint --list-keys
//	gpg --batch --no-tty --no-auto-key-locate --no-auto-check-trustdb --trust-model always --with-colons --fixed-list-mode --with-fingerprint --with-fingerprint --list-secret-keys
//
// The third command has --no-autostart before --list-secret-keys when the
// home holds no private key files, see below. The listings are in the colon
// format of doc/DETAILS in the GnuPG source.
//
// The GnuPG home is the one gpg prints on the "Home:" line of --version, so
// GNUPGHOME is honored; ~/.gnupg is assumed when the line is missing.
//
// The scanner is skipped, with the reason in Result.Skipped and no assets,
// when neither program is installed, when the home does not exist, when the
// home has no keyring (pubring.kbx, pubring.gpg or public-keys.d/pubring.db)
// and when the keyring has no keys.
//
// # What is not touched
//
// The options are chosen so that listing does not change the home and never
// reaches the network:
//
//   - No listing is run on a home without a keyring: gpg would create
//     pubring.kbx and trustdb.gpg there.
//   - --trust-model always and --no-auto-check-trustdb stop gpg from creating
//     or rebuilding trustdb.gpg.
//   - With GnuPG 2.1 and later, listing secret keys starts gpg-agent when it
//     is not running. When private-keys-v1.d holds no key file there is
//     nothing for an agent to report, so --no-autostart is added: a running
//     or forwarded agent is still asked, none is started.
//   - With GnuPG 2.1 and later, a secring.gpg that has not been migrated
//     (no .gpg-v21-migrated next to it) would be imported into the agent's
//     key store by --list-secret-keys. The secret listing is not run in that
//     case and Result.Partial says so.
//   - --no-auto-key-locate, and no option that names a key server.
//   - --batch --no-tty: gpg cannot prompt.
//
// Two things remain outside the scanner's control. A home that uses keyboxd
// ("use-keyboxd" in common.conf, the default for homes created by upstream
// GnuPG 2.4.1 and later) can only be listed through the keyboxd daemon, which
// gpg starts. And when key files are present, gpg starts gpg-agent to ask
// which secret keys it has. Neither changes any key.
//
// Secret key material is never read: the scanner sees gpg's listings only,
// which contain public data. User ids of other people's keys are dropped
// while parsing and appear in no asset.
//
// # Asset: model.KindPGPKey
//
// One asset per primary key and one per subkey, including revoked, expired,
// disabled and invalid ones (see the validity attribute). The user's own key
// blocks come first, in the order gpg lists them, each primary key followed
// by its subkeys; other people's keys follow in the same arrangement.
//
// A key block is "the user's own" when gpg lists its primary key among the
// secret keys, whether the secret part is on this machine, on a smartcard or
// offline.
//
//	ID        model.NewAssetID(KindPGPKey, <fingerprint>) for a primary key,
//	          model.NewAssetID(KindPGPKey, <primary fingerprint>, <fingerprint>)
//	          for a subkey. Where gpg printed no fingerprint the part is
//	          "keyid:<16 hex digits>" instead.
//	Name      "OpenPGP key 6C7EE1B8621CC013" or "OpenPGP subkey 06AD222CADF6A6E1"
//	          (the 64-bit key id).
//	Usage     From the key's own capability letters (lower case in the
//	          capabilities attribute), first match wins:
//	            e or r        model.UsageEncryption
//	            s, c or t     model.UsageSigning
//	            a             model.UsageAuthentication
//	          A primary key that certifies, signs and encrypts is therefore
//	          UsageEncryption. With no capability letters at all (secret keys
//	          GnuPG 1.4 lists that are missing from the public keyring, keys
//	          GnuPG cannot use) the algorithm decides: encryption-only
//	          algorithms (2, 8, 16, 18, 25, 26, 35 to 40) give
//	          UsageEncryption, signature-only ones (3, 17, 19, 22, 27, 28, 30
//	          to 34) give UsageSigning, anything else model.UsageNone.
//	Location  Path is the GnuPG home in display form ("~/.gnupg"), Detail is
//	          "key 621CC013" or "subkey ADF6A6E1": the short key id, the last
//	          8 digits of keyid.
//	Scanner   "gpg"
//
// Algorithms holds exactly one entry:
//
//	Scheme  model.SchemePGPKey
//	Role    model.RoleKey
//	Raw     a lower-case name derived from the algorithm id (attribute
//	        algo_id) and the curve field (attribute curve), see the table
//	Bits    set only where the table says so
//
//	algo_id   Raw                                             Bits
//	1, 2, 3   "rsa"                                           key length
//	16, 20    "elgamal"                                       key length
//	17        "dsa"                                           key length
//	18        "ecdh-<curve>": "ecdh-cv25519", "ecdh-x448",    -
//	          "ecdh-nistp256", "ecdh-nistp384", "ecdh-nistp521",
//	          "ecdh-brainpoolP256r1", "ecdh-brainpoolP384r1",
//	          "ecdh-brainpoolP512r1", "ecdh-secp256k1"
//	19        "ecdsa-<curve>": "ecdsa-nistp256", "ecdsa-nistp384",  -
//	          "ecdsa-nistp521", "ecdsa-brainpoolP256r1",
//	          "ecdsa-brainpoolP384r1", "ecdsa-brainpoolP512r1",
//	          "ecdsa-secp256k1"
//	22        "eddsa-ed25519", "eddsa-ed448"                  -
//	25        "x25519"                                        -
//	26        "x448"                                          -
//	27        "ed25519"                                       -
//	28        "ed448"                                         -
//	8         "mlkem<set>-<curve>" with set 512, 768 or 1024: -
//	          "mlkem768-x25519", "mlkem1024-x448",
//	          "mlkem768-brainpoolP256r1", "mlkem768-brainpoolP384r1",
//	          "mlkem1024-brainpoolP384r1", "mlkem1024-brainpoolP512r1",
//	          "mlkem768-nistp256", "mlkem1024-nistp384"
//	30        "mldsa65-ed25519"                               -
//	31        "mldsa87-ed448"                                 -
//	32        "slhdsa-shake-128s"                             -
//	33        "slhdsa-shake-128f"                             -
//	34        "slhdsa-shake-256s"                             -
//	35        "mlkem768-x25519"                               -
//	36        "mlkem1024-x448"                                -
//	37        "mlkem768-nistp384"                             -
//	38        "mlkem1024-nistp521"                            -
//	39        "mlkem768-brainpoolP384r1"                      -
//	40        "mlkem1024-brainpoolP512r1"                     -
//	other     "id:<n>", for example "id:9"                    key length if stated
//
// Notes on the table:
//
//   - <curve> is the curve exactly as GnuPG prints it, with one exception:
//     GnuPG's "cv448" becomes "x448" in "ecdh-x448". For a curve GnuPG has
//     no name for it prints the dotted object identifier, which gives for
//     example "ecdsa-1.2.840.10045.3.1.1".
//   - When gpg prints no curve for ids 18, 19 or 22 (GnuPG 2.0 and older),
//     Raw is the bare "ecdh", "ecdsa" or "eddsa" and Bits is the key length.
//   - Id 8 is LibrePGP's Kyber, the post-quantum format GnuPG 2.5 creates. It
//     is always a composite with an ECDH curve. GnuPG names the pair in the
//     curve field ("ky768_cv25519", "ky1024_bp384"); the scanner rewrites
//     "ky768" to "mlkem768" and the short curve names cv25519, cv448, bp256,
//     bp384, bp512 to x25519, x448, brainpoolP256r1, brainpoolP384r1,
//     brainpoolP512r1. GnuPG 2.5.0 and 2.5.1 left the field empty; Raw is
//     then "id:8".
//   - Ids 35 and 36 are the RFC 9980 composites. "mlkem768-x25519" can thus
//     come from id 8 or from id 35. These are different, incompatible key
//     formats built from the same two primitives; use algo_id to tell them
//     apart.
//   - Ids 37 to 40 are what GnuPG 2.5.23 and later print for ML-KEM over NIST
//     and Brainpool curves. They are requested by
//     draft-ietf-openpgp-nist-bp-comp and not registered with IANA.
//   - GnuPG lists RFC 9580 and RFC 9980 keys (ids 25, 27, 35 to 40) as usable
//     only when the user has set allow-9980; otherwise they appear with
//     validity "invalid".
//   - Bits is the key length gpg prints. It is not set for curves and fixed
//     parameter sets, where the name says it all; the bits attribute has
//     gpg's number in every case.
//
// Attrs:
//
//	fingerprint          Fingerprint in upper-case hex: 40 digits for
//	                     version 4 keys, 64 for version 5 and 6 keys, 32 for
//	                     version 3 keys. Absent only if gpg printed none.
//	                     "DA75FCB88126CC6CBBC0D367996493FF6EA211C3"
//	keyid                64-bit key id, 16 upper-case hex digits. Always set.
//	                     "996493FF6EA211C3"
//	role                 "primary" or "subkey". Always set.
//	primary_fingerprint  Subkeys only: fingerprint of the primary key.
//	primary_keyid        Subkeys only: key id of the primary key.
//	algo_id              OpenPGP public key algorithm id in decimal, as gpg
//	                     prints it. Always set. "22"
//	bits                 Key length gpg reports, in decimal; absent when gpg
//	                     prints 0. For curves this is the curve size as that
//	                     GnuPG version counts it (ed25519 is "255" or "256"),
//	                     for id 8 the ML-KEM parameter set. "4096"
//	curve                Field 17 exactly as printed; absent when empty. A
//	                     curve name for ids 18, 19 and 22 ("ed25519",
//	                     "cv25519", "cv448", "nistp384", "brainpoolP256r1",
//	                     "secp256k1"), GnuPG's composite name for id 8
//	                     ("ky768_bp256"), and from GnuPG 2.5.25 its own names
//	                     for the RFC 9580 and RFC 9980 ids ("ietf25",
//	                     "ietf27", "mlk768", "mlk768_np384").
//	capabilities         Field 12 exactly as printed; absent when empty.
//	                     Lower-case letters are what this key may do: e
//	                     encrypt, s sign, c certify, a authenticate, r
//	                     restricted encryption, t timestamp, g group key, ?
//	                     unknown. On a primary key GnuPG adds upper-case E, S,
//	                     C, A for what the whole key block can currently do,
//	                     and D when the key is disabled. "scESC", "e"
//	created              Creation time, RFC 3339 in UTC. Absent if gpg printed
//	                     none. "2026-12-06T21:50:15Z"
//	expires              Expiration time, RFC 3339 in UTC, or "never". Absent
//	                     if gpg printed something that is not a date.
//	validity             Always set. One of
//	                       "ok"        none of the below
//	                       "revoked"   gpg marks the key revoked
//	                       "expired"   gpg marks it expired, or expires is
//	                                   before the time of the scan
//	                       "disabled"  the user disabled the key
//	                       "invalid"   gpg cannot use the key (no valid
//	                                   self-signature, or an algorithm it
//	                                   does not accept)
//	                     A subkey that is "ok" by itself reports the validity
//	                     of its primary key when that is not "ok", because
//	                     such a subkey cannot be used either. Web-of-trust
//	                     validity (whether the user trusts the key to belong
//	                     to its owner) is not reported.
//	secret               Set on every key of the user's own key blocks and
//	                     absent on other people's keys.
//	                       "true"  the secret key is in this GnuPG home
//	                       "stub"  it is not: it lives on a smartcard (see
//	                               card_serial), is kept offline (gpg shows
//	                               "sec#" or "ssb#"), or is a key of the
//	                               user's block that gpg does not list among
//	                               the secret keys
//	card_serial          Serial number of the smartcard or token holding the
//	                     secret key, as gpg prints it. Only with secret
//	                     "stub". "D2760001240103040006123456780000"
//	uid                  The primary user id of the key block, usually
//	                     "Name <address>". Set on the primary key and all
//	                     subkeys of the user's own key blocks only, and absent
//	                     there when the block has no user id. Never set for
//	                     other people's keys. It is the first user id that is
//	                     not revoked or expired, cut to 256 bytes.
//	compliance           Field 18 exactly as printed; absent when empty.
//	                     Space separated numbers from doc/DETAILS: 8 the key
//	                     conforms to RFC 4880bis, 23 to the "de-vs" mode, 6001
//	                     gpg's screening found the ROCA weakness. "8 23"
//	keygrip              gpg-agent's name for the key: 40 hex digits, or two
//	                     such values joined by a comma for a composite key.
//	                     Present when gpg printed one, which GnuPG 2.1 and
//	                     later do for the user's own keys.
//
// # Asset: model.KindSoftware
//
// One asset for the GnuPG program that was used. It is the first asset of
// the result.
//
//	ID        model.NewAssetID(KindSoftware, "gpg", "gnupg", <path>). The
//	          system scanner may report the same executable under its own
//	          id; this is the asset that carries Algorithms.
//	Name      "gnupg"
//	Usage     model.UsageNone
//	Location  Path is the executable in display form, "/usr/bin/gpg"
//	Scanner   "gpg"
//
// Algorithms lists what the "Pubkey:" line of gpg --version names, in gpg's
// order and without repeats:
//
//	Scheme  model.SchemePGPKey
//	Role    model.RoleSupported
//	Raw     family names in the vocabulary of the key table: "rsa" (gpg
//	        prints RSA, and RSA-E and RSA-S in 1.4), "elgamal" (ELG, ELG-E),
//	        "dsa", "ecdh", "ecdsa", "eddsa", "mlkem" (gpg prints Kyber: it
//	        can create and use id 8 keys). A GnuPG with allow-9980 set adds
//	        "x25519" (ietf25), "ed25519" (ietf27), "mlkem768-x25519"
//	        (mlk768), "mlkem1024-x448" (mlk1024), "mlkem768-nistp384",
//	        "mlkem1024-nistp521", "mlkem768-brainpoolP384r1" and
//	        "mlkem1024-brainpoolP512r1". A word that is not known is passed
//	        on in lower case.
//	Bits    never set
//
// So "this GnuPG can make post-quantum encryption keys" is: some supported
// Raw starts with "mlkem". No GnuPG release lists a post-quantum signature
// algorithm at the time of writing (2.5.24).
//
// Attrs:
//
//	name           "gnupg"
//	version        Version from the first line of gpg --version. "2.4.7"
//	version_major  First number of version. "2"
//	version_minor  Second number of version. "4"
//	raw            The first line itself. "gpg (GnuPG) 2.4.7",
//	               "gpg (GnuPG/MacGPG2) 2.2.41"
//	path           The executable in display form. "/usr/bin/gpg"
//	libgcrypt      Version of the Libgcrypt in use. Absent for GnuPG 1.4,
//	               which has its own cryptography. "1.11.0"
//	home           The GnuPG home in display form. "~/.gnupg"
//	pubkey         The "Pubkey:" list as gpg prints it, joined with ", ".
//	               "RSA, Kyber, ELG, DSA, ECDH, ECDSA, EDDSA"
//
// # Limits
//
// The user's own keys are always reported in full. For other people's keys
// reporting stops once 5000 assets (primary keys and subkeys) are reached;
// the keys after that point in gpg's listing are left out and Result.Partial
// says how many. Other reasons for Result.Partial: a gpg command failed or
// did not finish within Options.Timeout (keys read up to that point are
// still reported), the secret listing was not run because of a pending
// secring.gpg migration, a key record could not be parsed, or a key lists
// more than 128 subkeys.
//
// When the secret listing fails or is not run, the user's own keys cannot be
// told apart: they are reported like other people's keys, without secret and
// uid.
package gpgscan
