package tlsscan

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// script plays the server side of a plaintext exchange from a fixed
// transcript and records what the client sent.
type script struct {
	server *strings.Reader
	client bytes.Buffer
}

func newScript(server string) *script { return &script{server: strings.NewReader(server)} }

func (s *script) Read(p []byte) (int, error)  { return s.server.Read(p) }
func (s *script) Write(p []byte) (int, error) { return s.client.Write(p) }

func TestStartTLS(t *testing.T) {
	const smtpEHLO = "250-mail.example.test\r\n250-SIZE 35882577\r\n250-STARTTLS\r\n250 HELP\r\n"
	tests := []struct {
		name    string
		proto   string
		server  string
		sent    string // what the client must have written; "" to skip the check
		wantErr string // "" for success
	}{
		{
			name: "smtp", proto: protoSMTP,
			server: "220 mail.example.test ESMTP\r\n" + smtpEHLO + "220 2.0.0 Ready to start TLS\r\n",
			sent:   "EHLO kexdoctor.invalid\r\nSTARTTLS\r\n",
		},
		{
			name: "smtp multi-line greeting and bare LF", proto: protoSMTP,
			server: "220-welcome\n220 really\n250-mx\n250 starttls\n220 go\n",
			sent:   "EHLO kexdoctor.invalid\r\nSTARTTLS\r\n",
		},
		{
			name: "smtp reply code without text", proto: protoSMTP,
			server: "220\r\n250-mx\r\n250 STARTTLS\r\n220\r\n",
		},
		{name: "smtp greeting refuses", proto: protoSMTP, server: "554 no service\r\n", wantErr: `SMTP greeting was 554 "no service", want 220`},
		{name: "smtp EHLO refused", proto: protoSMTP, server: "220 hi\r\n502 not implemented\r\n", wantErr: "answered EHLO with 502"},
		{name: "smtp without STARTTLS", proto: protoSMTP, server: "220 hi\r\n250-mx\r\n250-SIZE 1\r\n250 HELP\r\n", wantErr: "does not offer STARTTLS"},
		{
			// The first EHLO line is the server's name, not a keyword.
			name: "smtp server merely named STARTTLS", proto: protoSMTP,
			server: "220 hi\r\n250 STARTTLS\r\n", wantErr: "does not offer STARTTLS",
		},
		{name: "smtp STARTTLS refused", proto: protoSMTP, server: "220 hi\r\n" + smtpEHLO + "454 TLS not available\r\n", wantErr: `answered STARTTLS with 454 "TLS not available"`},
		{name: "smtp not SMTP at all", proto: protoSMTP, server: "SSH-2.0-OpenSSH_10.6\r\n", wantErr: "malformed SMTP reply line"},
		{name: "smtp short line", proto: protoSMTP, server: "22\r\n", wantErr: "malformed SMTP reply line"},
		{name: "smtp bad separator", proto: protoSMTP, server: "220+hi\r\n", wantErr: "malformed SMTP reply line"},
		{name: "smtp code changes mid-reply", proto: protoSMTP, server: "220-a\r\n221 b\r\n", wantErr: "malformed SMTP reply line"},
		{name: "smtp endless reply", proto: protoSMTP, server: strings.Repeat("220-more\r\n", 500), wantErr: "longer than 128 lines"},
		{name: "smtp overlong line", proto: protoSMTP, server: "220 " + strings.Repeat("x", 5000) + "\r\n", wantErr: "longer than 2048 bytes"},
		{name: "smtp closes early", proto: protoSMTP, server: "220 hi\r\n250-mx\r\n", wantErr: "read server line"},
		{name: "smtp silent", proto: protoSMTP, server: "", wantErr: "read server line"},
		{
			name: "smtp plaintext after the go-ahead", proto: protoSMTP,
			server:  "220 hi\r\n" + smtpEHLO + "220 go\r\n250 injected\r\n",
			wantErr: "plaintext after agreeing to start TLS",
		},

		{
			name: "imap", proto: protoIMAP,
			server: "* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\nkx1 OK Begin TLS negotiation now\r\n",
			sent:   "kx1 STARTTLS\r\n",
		},
		{name: "imap untagged lines first", proto: protoIMAP, server: "* OK hi\r\n* CAPABILITY IMAP4rev2\r\n* 3 EXISTS\r\nkx1 ok go\r\n"},
		{name: "imap bye", proto: protoIMAP, server: "* BYE overloaded\r\n", wantErr: `IMAP greeting was "* BYE overloaded"`},
		{name: "imap preauth", proto: protoIMAP, server: "* PREAUTH hello\r\n", wantErr: "IMAP greeting was"},
		{name: "imap refuses", proto: protoIMAP, server: "* OK hi\r\nkx1 NO TLS not available\r\n", wantErr: `answered STARTTLS with "kx1 NO TLS not available"`},
		{name: "imap bad", proto: protoIMAP, server: "* OK hi\r\nkx1 BAD unknown command\r\n", wantErr: "answered STARTTLS with"},
		{name: "imap junk", proto: protoIMAP, server: "* OK hi\r\njunk\r\n", wantErr: "malformed IMAP response line"},
		{name: "imap other tag", proto: protoIMAP, server: "* OK hi\r\nkx2 OK\r\n", wantErr: "malformed IMAP response line"},
		{name: "imap endless untagged", proto: protoIMAP, server: "* OK hi\r\n" + strings.Repeat("* x\r\n", 500), wantErr: "longer than 128 lines"},
		{name: "imap plaintext after OK", proto: protoIMAP, server: "* OK hi\r\nkx1 OK go\r\n* injected\r\n", wantErr: "plaintext after agreeing"},

		{name: "pop3", proto: protoPOP3, server: "+OK POP3 ready <1896.697170952@dbc.mtview.ca.us>\r\n+OK Begin TLS\r\n", sent: "STLS\r\n"},
		{name: "pop3 greeting error", proto: protoPOP3, server: "-ERR busy\r\n", wantErr: `POP3 greeting was "-ERR busy"`},
		{name: "pop3 refuses", proto: protoPOP3, server: "+OK hi\r\n-ERR no TLS\r\n", wantErr: `answered STLS with "-ERR no TLS"`},
		{name: "pop3 closes", proto: protoPOP3, server: "+OK hi\r\n", wantErr: "read server line"},

		{name: "postgres", proto: protoPostgres, server: "S", sent: "\x00\x00\x00\x08\x04\xd2\x16\x2f"},
		{name: "postgres declines", proto: protoPostgres, server: "N", wantErr: "not willing to use TLS"},
		{name: "postgres error response", proto: protoPostgres, server: "E\x00\x00\x00\x10", wantErr: "byte 0x45"},
		{name: "postgres closes", proto: protoPostgres, server: "", wantErr: "read SSLRequest answer"},

		{name: "unknown protocol", proto: "xmpp", server: "", wantErr: `no STARTTLS implementation for "xmpp"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScript(tc.server)
			err := startTLS(tc.proto, s)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("startTLS: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("startTLS succeeded, want an error mentioning %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("err = %q, want it to mention %q", err, tc.wantErr)
			}
			if tc.sent != "" && s.client.String() != tc.sent {
				t.Errorf("client sent %q, want %q", s.client.String(), tc.sent)
			}
		})
	}
}

// deaf is a connection whose writes fail.
type deaf struct{ *strings.Reader }

func (deaf) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestStartTLSWriteFails(t *testing.T) {
	servers := map[string]string{
		protoSMTP:     "220 hi\r\n",
		protoIMAP:     "* OK hi\r\n",
		protoPOP3:     "+OK hi\r\n",
		protoPostgres: "",
	}
	for proto, greeting := range servers {
		err := startTLS(proto, deaf{strings.NewReader(greeting)})
		if err == nil || !strings.Contains(err.Error(), "send ") || !strings.Contains(err.Error(), "broken pipe") {
			t.Errorf("%s: err = %v, want the failed send", proto, err)
		}
	}
}

// The SSLRequest code is 1234 in the high half and 5679 in the low half.
func TestPostgresSSLRequestCode(t *testing.T) {
	s := newScript("S")
	if err := startTLS(protoPostgres, s); err != nil {
		t.Fatal(err)
	}
	b := s.client.Bytes()
	if len(b) != 8 {
		t.Fatalf("SSLRequest is %d bytes, want 8", len(b))
	}
	length := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	code := int(b[4])<<24 | int(b[5])<<16 | int(b[6])<<8 | int(b[7])
	if length != 8 || code != 80877103 {
		t.Errorf("SSLRequest length %d code %d, want 8 and 80877103", length, code)
	}
	if code>>16 != 1234 || code&0xffff != 5679 {
		t.Errorf("SSLRequest code halves are %d and %d, want 1234 and 5679", code>>16, code&0xffff)
	}
	// Only the answer byte may be consumed; what follows is the handshake.
	s = newScript("S\x16\x03\x03")
	if err := startTLS(protoPostgres, s); err != nil {
		t.Fatal(err)
	}
	if s.server.Len() != 3 {
		t.Errorf("%d bytes left after the answer, want 3: the probe read past it", s.server.Len())
	}
}

// Server text reaches error messages, and from there reports and terminals.
func TestServerTextIsQuoted(t *testing.T) {
	err := startTLS(protoSMTP, newScript("554 \x1b[31mred\x1b[0m \x07bell "+strings.Repeat("A", 400)+"\r\n"))
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b\x07") {
		t.Errorf("error carries raw control characters: %q", msg)
	}
	if len(msg) > 200 {
		t.Errorf("error is %d bytes long; server text is not bounded", len(msg))
	}
}

func TestQuote(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain text", `"plain text"`},
		{"", `""`},
		{"tab\there", `"tab\there"`},
		{"esc\x1b[0m", `"esc\x1b[0m"`},
		{"caf\u00e9", `"caf\u00e9"`},
		{"bad\xc0utf8", `"bad\ufffdutf8"`},
		{strings.Repeat("a", 130), `"` + strings.Repeat("a", 119) + `..."`},
	}
	for _, tc := range tests {
		if got := quote(tc.in); got != tc.want {
			t.Errorf("quote(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
	// The bound holds for the output, whatever the input expands to.
	for _, in := range []string{strings.Repeat("\xc0", 500), strings.Repeat("\U0010ffff", 500), strings.Repeat("\x00", 500)} {
		if got := quote(in); len(got) > 125 {
			t.Errorf("quote of %d hostile bytes is %d bytes long", len(in), len(got))
		}
	}
}

func TestSMTPLine(t *testing.T) {
	tests := []struct {
		line string
		code int
		more bool
		text string
		ok   bool
	}{
		{"250 OK", 250, false, "OK", true},
		{"250-SIZE 10", 250, true, "SIZE 10", true},
		{"250", 250, false, "", true},
		{"250 ", 250, false, "", true},
		{"250-", 250, true, "", true},
		{"25", 0, false, "", false},
		{"", 0, false, "", false},
		{"2x0 hi", 0, false, "", false},
		{"250hi", 0, false, "", false},
		{"２５０ hi", 0, false, "", false},
	}
	for _, tc := range tests {
		code, more, text, ok := smtpLine(tc.line)
		if code != tc.code || more != tc.more || text != tc.text || ok != tc.ok {
			t.Errorf("smtpLine(%q) = %d %v %q %v, want %d %v %q %v", tc.line, code, more, text, ok, tc.code, tc.more, tc.text, tc.ok)
		}
	}
}

func FuzzStartTLS(f *testing.F) {
	seeds := []string{
		"220 hi\r\n250-mx\r\n250 STARTTLS\r\n220 go\r\n",
		"* OK hi\r\nkx1 OK go\r\n",
		"+OK hi\r\n+OK go\r\n",
		"S", "N", "",
		"220-\r\n220-\r\n", "250", "* ", "kx1 ", "+", "\r\n\r\n", strings.Repeat("9", 4000),
	}
	for i, s := range seeds {
		f.Add(uint8(i), s)
	}
	protos := []string{protoSMTP, protoIMAP, protoPOP3, protoPostgres}
	f.Fuzz(func(t *testing.T, which uint8, server string) {
		s := newScript(server)
		err := startTLS(protos[int(which)%len(protos)], s)
		// However the server behaves, the client says very little.
		if s.client.Len() > 64 {
			t.Fatalf("client wrote %d bytes", s.client.Len())
		}
		if err != nil && len(err.Error()) > 250 {
			t.Fatalf("error of %d bytes", len(err.Error()))
		}
	})
}
