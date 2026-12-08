package tlsscan

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Limits on what a server may send before TLS starts. A greeting or a
// capability list is a few short lines; anything beyond these bounds is not
// a server this probe can talk to.
const (
	maxLineLen    = 2048 // RFC 5321, Section 4.5.3.1.5 allows 512 for a reply line
	maxReplyLines = 128
)

// ehloName is what the SMTP probe calls itself. It says nothing about the
// machine running the scan, and .invalid (RFC 2606) cannot collide with a
// real domain.
const ehloName = "kexdoctor.invalid"

// startTLS speaks the plaintext part of proto on conn and returns once the
// server has agreed to start TLS. The next byte on the connection belongs to
// the handshake. The caller sets deadlines on conn.
func startTLS(proto string, conn io.ReadWriter) error {
	switch proto {
	case protoSMTP:
		return startTLSLines(conn, smtpStartTLS)
	case protoIMAP:
		return startTLSLines(conn, imapStartTLS)
	case protoPOP3:
		return startTLSLines(conn, pop3StartTLS)
	case protoPostgres:
		return postgresStartTLS(conn)
	}
	return fmt.Errorf("no STARTTLS implementation for %q", proto)
}

// lineConn reads CRLF-terminated lines with a length bound and writes
// commands.
type lineConn struct {
	r *bufio.Reader
	w io.Writer
}

// startTLSLines runs a line-based exchange and then checks that the server
// sent nothing beyond its go-ahead. Bytes buffered at that point would be
// plaintext sitting where the TLS handshake must begin; reading on would
// treat injected plaintext as part of the session (the STARTTLS injection
// class of bugs, CVE-2011-0411 and relatives).
func startTLSLines(conn io.ReadWriter, exchange func(*lineConn) error) error {
	lc := &lineConn{r: bufio.NewReaderSize(conn, maxLineLen), w: conn}
	if err := exchange(lc); err != nil {
		return err
	}
	if n := lc.r.Buffered(); n > 0 {
		return fmt.Errorf("server sent %d bytes of plaintext after agreeing to start TLS", n)
	}
	return nil
}

// line reads one line without its line ending.
func (c *lineConn) line() (string, error) {
	b, err := c.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", fmt.Errorf("server line longer than %d bytes", maxLineLen)
	}
	if err != nil {
		return "", fmt.Errorf("read server line: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (c *lineConn) send(command string) error {
	if _, err := io.WriteString(c.w, command+"\r\n"); err != nil {
		return fmt.Errorf("send %s: %w", command, err)
	}
	return nil
}

// smtpStartTLS follows RFC 3207: greeting, EHLO, STARTTLS.
func smtpStartTLS(c *lineConn) error {
	if code, lines, err := c.smtpReply(); err != nil {
		return err
	} else if code != 220 {
		return fmt.Errorf("SMTP greeting was %d %s, want 220", code, quote(first(lines)))
	}
	if err := c.send("EHLO " + ehloName); err != nil {
		return err
	}
	code, lines, err := c.smtpReply()
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf("SMTP server answered EHLO with %d %s", code, quote(first(lines)))
	}
	if !smtpOffers(lines, "STARTTLS") {
		return errors.New("SMTP server does not offer STARTTLS")
	}
	if err := c.send("STARTTLS"); err != nil {
		return err
	}
	if code, lines, err = c.smtpReply(); err != nil {
		return err
	} else if code != 220 {
		return fmt.Errorf("SMTP server answered STARTTLS with %d %s", code, quote(first(lines)))
	}
	return nil
}

// smtpReply reads one reply, which may span lines (RFC 5321, Section 4.2.1):
// every line starts with the same three-digit code, followed by "-" on all
// lines but the last. It returns the code and the text of each line.
func (c *lineConn) smtpReply() (int, []string, error) {
	var lines []string
	code := 0
	for len(lines) < maxReplyLines {
		line, err := c.line()
		if err != nil {
			return 0, nil, err
		}
		n, more, text, ok := smtpLine(line)
		if !ok || (code != 0 && n != code) {
			return 0, nil, fmt.Errorf("malformed SMTP reply line %s", quote(line))
		}
		code = n
		lines = append(lines, text)
		if !more {
			return code, lines, nil
		}
	}
	return 0, nil, fmt.Errorf("SMTP reply longer than %d lines", maxReplyLines)
}

// smtpLine splits "250-SIZE 1000" into 250, true, "SIZE 1000".
func smtpLine(line string) (code int, more bool, text string, ok bool) {
	if len(line) < 3 {
		return 0, false, "", false
	}
	for i := 0; i < 3; i++ {
		if line[i] < '0' || line[i] > '9' {
			return 0, false, "", false
		}
		code = code*10 + int(line[i]-'0')
	}
	if len(line) == 3 {
		return code, false, "", true
	}
	switch line[3] {
	case '-':
		return code, true, line[4:], true
	case ' ':
		return code, false, line[4:], true
	}
	return 0, false, "", false
}

// smtpOffers reports whether an EHLO reply lists a keyword. The first line
// is the server's greeting, not a keyword (RFC 5321, Section 4.1.1.1).
func smtpOffers(lines []string, keyword string) bool {
	for i, l := range lines {
		if i == 0 {
			continue
		}
		word, _, _ := strings.Cut(l, " ")
		if strings.EqualFold(word, keyword) {
			return true
		}
	}
	return false
}

// imapTag marks the one command this probe sends.
const imapTag = "kx1"

// imapStartTLS follows RFC 9051, Sections 7.1 and 6.2.1: an untagged
// greeting, then STARTTLS answered by a tagged OK. Untagged lines before the
// tagged response are allowed and ignored.
func imapStartTLS(c *lineConn) error {
	greeting, err := c.line()
	if err != nil {
		return err
	}
	if !hasPrefixFold(greeting, "* OK") {
		return fmt.Errorf("IMAP greeting was %s, want * OK", quote(greeting))
	}
	if err := c.send(imapTag + " STARTTLS"); err != nil {
		return err
	}
	for i := 0; i < maxReplyLines; i++ {
		line, err := c.line()
		if err != nil {
			return err
		}
		switch {
		case hasPrefixFold(line, imapTag+" OK"):
			return nil
		case hasPrefixFold(line, imapTag+" "):
			return fmt.Errorf("IMAP server answered STARTTLS with %s", quote(line))
		case strings.HasPrefix(line, "* "):
			continue
		}
		return fmt.Errorf("malformed IMAP response line %s", quote(line))
	}
	return fmt.Errorf("IMAP response longer than %d lines", maxReplyLines)
}

// pop3StartTLS follows RFC 2595, Section 4: a +OK greeting, then STLS
// answered by +OK.
func pop3StartTLS(c *lineConn) error {
	greeting, err := c.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "+OK") {
		return fmt.Errorf("POP3 greeting was %s, want +OK", quote(greeting))
	}
	if err := c.send("STLS"); err != nil {
		return err
	}
	reply, err := c.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(reply, "+OK") {
		return fmt.Errorf("POP3 server answered STLS with %s", quote(reply))
	}
	return nil
}

// postgresStartTLS sends an SSLRequest and reads the one-byte answer
// (PostgreSQL documentation, "Message Flow", "SSL Session Encryption").
//
// SSLRequest is Int32(8), the message length, then Int32(80877103), the
// request code: 1234 in the high 16 bits and 5679 in the low 16 bits.
//
// Exactly one byte is read, unbuffered, so nothing the server might send
// after it is consumed here.
func postgresStartTLS(conn io.ReadWriter) error {
	sslRequest := []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslRequest); err != nil {
		return fmt.Errorf("send SSLRequest: %w", err)
	}
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil {
		return fmt.Errorf("read SSLRequest answer: %w", err)
	}
	switch answer[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("PostgreSQL server answered the SSLRequest with N: it is not willing to use TLS")
	}
	return fmt.Errorf("PostgreSQL server answered the SSLRequest with byte 0x%02x, want S or N", answer[0])
}

func first(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[0]
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// quote renders server text for an error message. The text ends up in a
// report and maybe on a terminal, so it is escaped to printable ASCII, and
// the result (not just the input) is bounded: one hostile byte can escape to
// six characters.
func quote(s string) string {
	const max = 120
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		esc := strconv.QuoteRuneToASCII(r)
		esc = esc[1 : len(esc)-1] // drop the single quotes
		if b.Len()+len(esc) > max {
			b.WriteString("...")
			break
		}
		b.WriteString(esc)
	}
	b.WriteByte('"')
	return b.String()
}
