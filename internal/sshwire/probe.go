package sshwire

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Limits for what a server may send before and in its first packet.
const (
	// maxBannerLine bounds one line before the key exchange. RFC 4253
	// section 4.2 allows 255 bytes for the identification string and sets
	// no limit for the lines a server may send before it.
	maxBannerLine = 8 << 10
	// maxPreBanner bounds everything sent before the identification string.
	maxPreBanner = 64 << 10
	// maxPacketLen bounds packet_length of the first packet. RFC 4253
	// section 6.1 requires implementations to handle 35000 bytes; OpenSSH
	// accepts 256 KiB.
	maxPacketLen = 256 << 10
	// maxSkippedPackets is how many SSH_MSG_IGNORE or SSH_MSG_DEBUG packets
	// may precede the KEXINIT.
	maxSkippedPackets = 4
	// maxClientVersion keeps our identification string within 255 bytes.
	maxClientVersion = 255 - len("SSH-2.0-") - len("\r\n")
)

// DefaultProbeTimeout bounds a probe whose context has no deadline.
const DefaultProbeTimeout = 10 * time.Second

// Message numbers (RFC 4253 section 12).
const (
	msgDisconnect = 1
	msgIgnore     = 2
	msgDebug      = 4
	msgKexInit    = 20
)

// Names that appear in kex_algorithms without being key exchange methods.
const (
	// kexStrictServer and kexStrictClient signal the strict key exchange
	// extension that counters the Terrapin attack (OpenSSH PROTOCOL 1.9).
	kexStrictServer = "kex-strict-s-v00@openssh.com"
	kexStrictClient = "kex-strict-c-v00@openssh.com"
	// extInfoServer and extInfoClient signal support for SSH_MSG_EXT_INFO
	// (RFC 8308 section 2.1).
	extInfoServer = "ext-info-s"
	extInfoClient = "ext-info-c"
)

// Errors specific to probing.
var (
	// ErrNotSSH means the peer closed the connection, or sent too much,
	// without ever sending an SSH identification string.
	ErrNotSSH = errors.New("no SSH identification string")
	// ErrUnsupportedProtocol means the server speaks only SSH protocol 1,
	// which has no KEXINIT to read.
	ErrUnsupportedProtocol = errors.New("server does not speak SSH protocol 2")
	// ErrNoKexInit means the server identified itself but its first packet
	// was not SSH_MSG_KEXINIT, for example because it disconnected.
	ErrNoKexInit = errors.New("server did not send SSH_MSG_KEXINIT")
)

// ServerHello is what an SSH server reveals before any authentication: its
// identification string and the algorithms it offers in SSH_MSG_KEXINIT
// (RFC 4253 sections 4.2 and 7.1). Every list is in the server's order of
// preference and every name in it is a valid RFC 4251 name, safe to print.
type ServerHello struct {
	// Banner is the full identification line without its line ending,
	// e.g. "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10". It contains only
	// printable ASCII.
	Banner string
	// ProtoVersion is "2.0", or "1.99" for a server that also speaks
	// protocol 1.
	ProtoVersion string
	// Software is the software version field, e.g. "OpenSSH_9.2p1". Pass
	// it, or Banner, to ParseSoftware.
	Software string
	// Comment is the optional text after the first space, e.g.
	// "Debian-2+deb12u10".
	Comment string

	// Kex lists the key exchange methods, without the pseudo-algorithms
	// that only signal extensions (see StrictKex and ExtInfo).
	Kex []string
	// HostKeyAlgorithms lists the signature algorithms the server can use
	// to prove its identity. These are algorithm names, not key types: an
	// RSA host key shows up as "rsa-sha2-512", "rsa-sha2-256" or "ssh-rsa".
	HostKeyAlgorithms []string
	// Ciphers, MACs and compression methods, client-to-server and
	// server-to-client.
	CiphersC2S, CiphersS2C         []string
	MACsC2S, MACsS2C               []string
	CompressionC2S, CompressionS2C []string

	// StrictKex is true when the server lists kex-strict-s-v00@openssh.com.
	StrictKex bool
	// ExtInfo is true when the server lists ext-info-s.
	ExtInfo bool
	// FirstKexFollows is the first_kex_packet_follows flag: the server has
	// sent a guessed key exchange packet right after its KEXINIT.
	FirstKexFollows bool
}

// Probe connects to an SSH server and reads what it announces before key
// exchange. See ProbeConn for what is sent and received. The connection is
// closed before Probe returns.
//
// network and addr are passed to net.Dialer.DialContext. Like ProbeConn,
// Probe can return a partly filled ServerHello together with an error.
func Probe(ctx context.Context, network, addr string, clientVersion string) (*ServerHello, error) {
	if err := checkClientVersion(clientVersion); err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("ssh probe: %w", err)
	}
	defer conn.Close()
	return ProbeConn(ctx, conn, clientVersion)
}

// ProbeConn runs the probe on an established connection. It does not close
// the connection.
//
// It reads the server's identification string, sends
// "SSH-2.0-"+clientVersion and reads one packet, which must be the server's
// SSH_MSG_KEXINIT. Nothing else is sent: no KEXINIT of our own, no key
// exchange, no authentication attempt. RFC 4253 section 7.1 has each side
// send its KEXINIT without waiting for the other, and the servers this was
// checked against do (OpenSSH 8.2 to 10.6, Dropbear 2026.94, which sends it
// before it has even read the client's identification string, and the Go
// x/crypto/ssh server). A server that waited for the client's KEXINIT would
// make the probe time out.
//
// clientVersion must be 1 to 245 printable ASCII characters, e.g.
// "kexdoctor_1.0".
//
// The context's deadline is applied to the connection with SetDeadline;
// without one DefaultProbeTimeout applies. Cancelling the context interrupts
// the probe.
//
// When the server has identified itself but the KEXINIT could not be
// obtained, the returned ServerHello is not nil: it holds the banner fields
// and empty algorithm lists, next to the error. Software and version are
// worth reporting even then.
func ProbeConn(ctx context.Context, conn net.Conn, clientVersion string) (*ServerHello, error) {
	if err := checkClientVersion(clientVersion); err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(DefaultProbeTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("ssh probe: set deadline: %w", err)
	}
	// Cancellation carries no deadline of its own. Moving the connection's
	// deadline into the past makes any blocked read or write return.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	hello, err := exchange(conn, clientVersion)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return hello, fmt.Errorf("ssh probe: %w: %w", cerr, err)
		}
		return hello, fmt.Errorf("ssh probe: %w", err)
	}
	return hello, nil
}

func checkClientVersion(v string) error {
	if v == "" || len(v) > maxClientVersion || v[0] == ' ' {
		return fmt.Errorf("ssh probe: client version must be 1 to %d characters: %w", maxClientVersion, ErrMalformed)
	}
	if !printable(v) {
		return fmt.Errorf("ssh probe: client version must be printable ASCII: %w", ErrMalformed)
	}
	return nil
}

// printable reports whether s is made of US-ASCII characters from space to
// tilde only.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// exchange performs the version exchange and reads the server's KEXINIT.
func exchange(conn net.Conn, clientVersion string) (*ServerHello, error) {
	// One buffered reader serves the text lines and the binary packet, so
	// bytes of the packet that arrive together with the banner are kept.
	br := bufio.NewReaderSize(conn, maxBannerLine)
	line, err := readIdentification(br)
	if err != nil {
		return nil, err
	}
	hello, err := parseIdentification(line)
	if err != nil {
		return nil, err
	}
	if hello.ProtoVersion != "2.0" && hello.ProtoVersion != "1.99" {
		return hello, fmt.Errorf("protocol version %s: %w", hello.ProtoVersion, ErrUnsupportedProtocol)
	}
	// A server may already have sent its first packet and closed, for
	// example to refuse the connection with SSH_MSG_DISCONNECT. The write
	// then fails although the packet is there to be read, so the read is
	// attempted regardless and a failed write is only mentioned next to a
	// failed read.
	_, werr := io.WriteString(conn, "SSH-2.0-"+clientVersion+"\r\n")
	payload, err := readKexInit(br)
	if err != nil {
		if werr != nil {
			return hello, fmt.Errorf("%w (sending the identification string failed: %v)", err, werr)
		}
		return hello, err
	}
	init, err := parseKexInit(payload)
	if err != nil {
		return hello, err
	}
	init.fill(hello)
	return hello, nil
}

// readIdentification returns the server's identification line without its
// line ending. RFC 4253 section 4.2: "The server MAY send other lines of
// data before sending the version string"; those are read and dropped.
func readIdentification(br *bufio.Reader) (string, error) {
	seen := 0
	for {
		line, err := br.ReadSlice('\n')
		seen += len(line)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return "", fmt.Errorf("line longer than %d bytes before the key exchange: %w", maxBannerLine, ErrTooLarge)
		case errors.Is(err, io.EOF):
			return "", fmt.Errorf("connection closed after %d bytes: %w", seen, ErrNotSSH)
		case err != nil:
			return "", fmt.Errorf("read identification string: %w", err)
		}
		if strings.HasPrefix(string(line), "SSH-") {
			// The RFC ends the line with CR LF; a bare LF is accepted too.
			return strings.TrimRight(string(line), "\r\n"), nil
		}
		if seen > maxPreBanner {
			return "", fmt.Errorf("more than %d bytes before the identification string: %w", maxPreBanner, ErrNotSSH)
		}
	}
}

// parseIdentification splits "SSH-protoversion-softwareversion SP comments"
// (RFC 4253 section 4.2). The software version may itself contain '-', so
// only the first one after "SSH-" separates.
func parseIdentification(line string) (*ServerHello, error) {
	if !printable(line) {
		return nil, fmt.Errorf("identification string has non-printable bytes: %w", ErrMalformed)
	}
	proto, rest, ok := strings.Cut(strings.TrimPrefix(line, "SSH-"), "-")
	software, comment, _ := strings.Cut(rest, " ")
	if !ok || proto == "" || software == "" {
		return nil, fmt.Errorf("identification string %q: %w", line, ErrMalformed)
	}
	return &ServerHello{
		Banner:       line,
		ProtoVersion: proto,
		Software:     software,
		Comment:      comment,
	}, nil
}

// readKexInit returns the payload of the server's SSH_MSG_KEXINIT. With
// strict key exchange the KEXINIT must be the very first packet; without it
// a server may send SSH_MSG_IGNORE or SSH_MSG_DEBUG first, so a few of
// those are tolerated.
func readKexInit(br *bufio.Reader) ([]byte, error) {
	for skipped := 0; ; skipped++ {
		payload, err := readPacket(br)
		if err != nil {
			return nil, err
		}
		switch msg := payload[0]; {
		case msg == msgKexInit:
			return payload, nil
		case msg == msgDisconnect:
			return nil, disconnectError(payload)
		case (msg == msgIgnore || msg == msgDebug) && skipped < maxSkippedPackets:
			continue
		default:
			return nil, fmt.Errorf("first packet is message %d: %w", msg, ErrNoKexInit)
		}
	}
}

// readPacket reads one unencrypted binary packet and returns its payload,
// which is never empty (RFC 4253 section 6):
//
//	uint32    packet_length   length of what follows
//	byte      padding_length
//	byte[n1]  payload         n1 = packet_length - padding_length - 1
//	byte[n2]  random padding  n2 = padding_length
//
// There is no MAC before keys are exchanged. The checks are the ones needed
// to read safely; the alignment and minimum padding rules of the RFC are
// not enforced, since a peer that breaks them is still telling us what it
// offers.
func readPacket(br *bufio.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return nil, fmt.Errorf("read packet header: %w", noEOF(err))
	}
	length := binary.BigEndian.Uint32(head[:4])
	padding := uint32(head[4])
	if length > maxPacketLen {
		return nil, fmt.Errorf("packet length %d: %w", length, ErrTooLarge)
	}
	// packet_length counts the padding_length byte, the padding and at
	// least one byte of payload, the message number.
	if length < padding+2 {
		return nil, fmt.Errorf("packet length %d with %d bytes of padding: %w", length, padding, ErrMalformed)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, fmt.Errorf("read packet of %d bytes: %w", length, noEOF(err))
	}
	return body[:uint32(len(body))-padding], nil
}

// noEOF turns the end of the stream into ErrTruncated: for a packet that
// has been announced, running out of bytes is a short read, not a normal
// end.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("connection closed: %w", ErrTruncated)
	}
	return err
}

// disconnectError describes an SSH_MSG_DISCONNECT (RFC 4253 section 11.1):
// byte 1, uint32 reason code, string description, string language tag.
func disconnectError(payload []byte) error {
	r := &reader{buf: payload[1:]}
	reason, err := r.u32()
	if err != nil {
		return fmt.Errorf("server disconnected: %w", ErrNoKexInit)
	}
	text, _ := r.bytes()
	if len(text) > 200 {
		text = text[:200]
	}
	// The description is the peer's free text: quote it so control
	// characters cannot reach a terminal or a log unescaped.
	return fmt.Errorf("server disconnected with reason %d %s: %w", reason, strconv.QuoteToASCII(string(text)), ErrNoKexInit)
}

// kexInit holds the name-lists of an SSH_MSG_KEXINIT in wire order.
type kexInit struct {
	lists   [10][]string
	follows bool
}

// The positions of the name-lists (RFC 4253 section 7.1).
const (
	listKex = iota
	listHostKey
	listCipherC2S
	listCipherS2C
	listMACC2S
	listMACS2C
	listCompC2S
	listCompS2C
	listLangC2S
	listLangS2C
)

var kexInitListNames = [10]string{
	"kex_algorithms",
	"server_host_key_algorithms",
	"encryption_algorithms_client_to_server",
	"encryption_algorithms_server_to_client",
	"mac_algorithms_client_to_server",
	"mac_algorithms_server_to_client",
	"compression_algorithms_client_to_server",
	"compression_algorithms_server_to_client",
	"languages_client_to_server",
	"languages_server_to_client",
}

// parseKexInit reads the payload of SSH_MSG_KEXINIT (RFC 4253 section 7.1):
//
//	byte       SSH_MSG_KEXINIT
//	byte[16]   cookie
//	name-list  x 10, in the order of kexInitListNames
//	boolean    first_kex_packet_follows
//	uint32     0 (reserved)
//
// Every algorithm name must be a valid RFC 4251 name. The two language
// lists carry RFC 3066 tags, not algorithm names; only their framing is
// checked and their content is dropped.
func parseKexInit(payload []byte) (*kexInit, error) {
	r := &reader{buf: payload}
	if msg, err := r.u8(); err != nil || msg != msgKexInit {
		return nil, fmt.Errorf("not a KEXINIT payload: %w", ErrMalformed)
	}
	if _, err := r.take(16); err != nil {
		return nil, fmt.Errorf("KEXINIT cookie: %w", err)
	}
	init := &kexInit{}
	for i, field := range kexInitListNames {
		raw, err := r.bytes()
		if err != nil {
			return nil, fmt.Errorf("KEXINIT %s: %w", field, err)
		}
		if i == listLangC2S || i == listLangS2C {
			continue
		}
		names := ParseNameList(string(raw))
		for _, n := range names {
			if !validName(n) {
				return nil, fmt.Errorf("KEXINIT %s: invalid algorithm name: %w", field, ErrMalformed)
			}
		}
		init.lists[i] = names
	}
	follows, err := r.u8()
	if err != nil {
		return nil, fmt.Errorf("KEXINIT first_kex_packet_follows: %w", err)
	}
	if _, err := r.u32(); err != nil {
		return nil, fmt.Errorf("KEXINIT reserved field: %w", err)
	}
	init.follows = follows != 0
	return init, nil
}

// fill copies the lists into a ServerHello, lifting the extension markers
// out of the key exchange list. The client-side markers have no business in
// a server's list, but a server that echoes them is not offering a key
// exchange method by that name, so they are removed as well.
func (k *kexInit) fill(h *ServerHello) {
	h.Kex = nil
	for _, name := range k.lists[listKex] {
		switch name {
		case kexStrictServer:
			h.StrictKex = true
		case extInfoServer:
			h.ExtInfo = true
		case kexStrictClient, extInfoClient:
		default:
			h.Kex = append(h.Kex, name)
		}
	}
	h.HostKeyAlgorithms = k.lists[listHostKey]
	h.CiphersC2S, h.CiphersS2C = k.lists[listCipherC2S], k.lists[listCipherS2C]
	h.MACsC2S, h.MACsS2C = k.lists[listMACC2S], k.lists[listMACS2C]
	h.CompressionC2S, h.CompressionS2C = k.lists[listCompC2S], k.lists[listCompS2C]
	h.FirstKexFollows = k.follows
}
