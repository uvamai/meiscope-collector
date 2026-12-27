package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// fuzzReader wraps arbitrary bytes in a bufio.Reader with the line buffer
// startTLS uses. The parsers' own length checks must bound what they read, so
// the input is not pre-capped here beyond the 1 MiB the fuzz body skips.
func fuzzReader(b []byte) *bufio.Reader {
	return bufio.NewReaderSize(bytes.NewReader(b), maxLineBytes)
}

// discardConn is a net.Conn that swallows the fixed request each reply reader
// writes and reads nothing, so the fuzz bytes alone drive the reply parsing.
type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return discardAddr{} }
func (discardConn) RemoteAddr() net.Addr             { return discardAddr{} }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

type discardAddr struct{}

func (discardAddr) Network() string { return "discard" }
func (discardAddr) String() string  { return "discard" }

// smtpReplyLines builds an n-line SMTP reply: n-1 continuation lines "220-"
// and a final "220 " line, each well under maxLineBytes.
func smtpReplyLines(n int) []byte {
	return []byte(strings.Repeat("220-\r\n", n-1) + "220 ok\r\n")
}

// smtpLongLine builds a one-line reply "220 " + k a's + CRLF. The trimmed
// line is 4+k bytes and the wire line is 6+k bytes; a wire line longer than
// the maxLineBytes buffer cannot be read back.
func smtpLongLine(k int) []byte {
	return []byte("220 " + strings.Repeat("a", k) + "\r\n")
}

// berElement builds a definite-length BER element with tag and a zero body of
// length bytes, using long-form length bytes when the length needs them.
func berElement(tag byte, length int) []byte {
	b := []byte{tag}
	switch {
	case length < 0x80:
		b = append(b, byte(length)) // #nosec G115 -- the seeds pass small fixed sizes
	case length < 0x100:
		b = append(b, 0x81, byte(length))
	case length < 0x10000:
		b = append(b, 0x82, byte(length>>8), byte(length)) // #nosec G115 -- the seeds pass small fixed sizes
	case length < 0x1000000:
		b = append(b, 0x83, byte(length>>16), byte(length>>8), byte(length)) // #nosec G115 -- the seeds pass small fixed sizes
	default:
		b = append(b, 0x84, byte(length>>24), byte(length>>16), byte(length>>8), byte(length)) // #nosec G115 -- the seeds pass small fixed sizes
	}
	return append(b, make([]byte, length)...)
}

// tdsRaw builds a TDS packet whose header claims a total length of n bytes,
// with a full header even when n is smaller than the header itself, and
// without the tdsMaxPacketBytes cap that tdsPacket enforces, so over-limit
// packets can be built for the reader's checks.
func tdsRaw(n int) []byte {
	b := make([]byte, max(n, tdsHeaderLen))
	b[0] = tdsTabularResult
	b[1] = tdsStatusEOM
	binary.BigEndian.PutUint16(b[2:], uint16(n)) // #nosec G115 -- the seeds pass small fixed sizes
	return b
}

// mysqlRaw builds a MySQL packet whose 3-byte little-endian length field
// claims n payload bytes, followed by n bytes of payload.
func mysqlRaw(n int) []byte {
	b := make([]byte, 4+n)
	b[0] = byte(n)       // #nosec G115 -- the seeds pass small fixed sizes
	b[1] = byte(n >> 8)  // #nosec G115 -- the seeds pass small fixed sizes
	b[2] = byte(n >> 16) // #nosec G115 -- the seeds pass small fixed sizes
	return b
}

// FuzzReadSMTPReply feeds arbitrary bytes to the SMTP reply reader. It must
// not panic, and when it succeeds the reply is bounded by maxReplyLines lines
// of at most maxLineBytes each.
func FuzzReadSMTPReply(f *testing.F) {
	f.Add([]byte("220 ready\r\n"))
	f.Add([]byte("220-fake.example.test ESMTP\r\n220 ready\r\n"))
	f.Add([]byte("250-"))
	f.Add([]byte(""))
	// Line count: at the limit, one over, one under.
	f.Add(smtpReplyLines(maxReplyLines))
	f.Add(smtpReplyLines(maxReplyLines + 1))
	f.Add(smtpReplyLines(maxReplyLines - 1))
	// Line length: the longest line that fits the buffer, one byte over, and
	// a line whose trimmed length exceeds maxLineBytes (caught if the buffer
	// limit is removed).
	f.Add(smtpLongLine(maxLineBytes - 6))
	f.Add(smtpLongLine(maxLineBytes - 5))
	f.Add(smtpLongLine(maxLineBytes + 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, lines, err := readSMTPReply(fuzzReader(b))
		if err != nil {
			return
		}
		if len(lines) < 1 || len(lines) > maxReplyLines {
			t.Fatalf("readSMTPReply returned %d lines", len(lines))
		}
		for _, l := range lines {
			if len(l) > maxLineBytes {
				t.Fatalf("line of %d bytes", len(l))
			}
		}
	})
}

// FuzzReadBERElement feeds arbitrary bytes to the LDAP BER element reader. It
// must not panic, and on success the element body is at most maxPreTLSBytes.
func FuzzReadBERElement(f *testing.F) {
	f.Add([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x82, 0x01})
	f.Add([]byte(""))
	// Element size: at the limit, one over, one under.
	f.Add(berElement(0x30, maxPreTLSBytes))
	f.Add(berElement(0x30, maxPreTLSBytes+1))
	f.Add(berElement(0x30, maxPreTLSBytes-1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		out, err := readBERElement(fuzzReader(b))
		if err != nil {
			return
		}
		_, body, _, err := berTLV(out)
		if err != nil {
			t.Fatalf("readBERElement returned a non-BER element: %v", err)
		}
		if len(body) > maxPreTLSBytes {
			t.Fatalf("BER element body of %d bytes", len(body))
		}
	})
}

// FuzzReadTDSPacket feeds arbitrary bytes to the TDS packet reader. It must
// not panic, and on success the payload is bounded by tdsMaxPacketBytes.
func FuzzReadTDSPacket(f *testing.F) {
	f.Add(tdsPacket(tdsTabularResult, 1, []byte{tdsOptTerminator}))
	f.Add(tdsPacket(tdsPrelogin, 1, nil))
	f.Add([]byte(""))
	// Lower bound: the header length is the smallest valid packet length; one
	// under it, and a header that claims a length smaller than the header
	// itself, are malformed.
	f.Add(tdsRaw(tdsHeaderLen))
	f.Add(tdsRaw(tdsHeaderLen + 1))
	f.Add(tdsRaw(tdsHeaderLen - 1))
	f.Add(tdsRaw(4))
	// Upper bound: at the maximum, one over, one under.
	f.Add(tdsRaw(tdsMaxPacketBytes + tdsHeaderLen))
	f.Add(tdsRaw(tdsMaxPacketBytes + tdsHeaderLen + 1))
	f.Add(tdsRaw(tdsMaxPacketBytes + tdsHeaderLen - 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, payload, err := readTDSPacket(bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(payload) > tdsMaxPacketBytes {
			t.Fatalf("TDS payload of %d bytes", len(payload))
		}
	})
}

// FuzzReadMySQLPacket feeds arbitrary bytes to the MySQL packet reader. It
// must not panic, and on success the payload is 1..1024 bytes.
func FuzzReadMySQLPacket(f *testing.F) {
	f.Add(mysqlGreeting(0xffff))
	f.Add([]byte{5, 0, 0, 0, 0xff, 0x6a, 0x04, 'H', 'o'})
	f.Add([]byte(""))
	// Lower bound: one byte of payload is the smallest valid packet; a header
	// that claims a length smaller than the header itself (zero) is malformed.
	f.Add(mysqlRaw(1))
	f.Add(mysqlRaw(0))
	// Upper bound: at the limit, one over, one under.
	f.Add(mysqlRaw(1024))
	f.Add(mysqlRaw(1025))
	f.Add(mysqlRaw(1023))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, payload, err := readMySQLPacket(fuzzReader(b))
		if err != nil {
			return
		}
		if len(payload) < 1 || len(payload) > 1024 {
			t.Fatalf("MySQL packet payload of %d bytes", len(payload))
		}
	})
}

// imapReply builds an IMAP greeting "* OK" followed by n untagged "* x" lines
// and a tagged "a1 OK" reply, each line well under maxLineBytes. The tagged
// reply is the (n+1)-th line after the greeting, so n lands the reply line
// count on both sides of maxReplyLines.
func imapReply(n int) []byte {
	return []byte("* OK ready\r\n" + strings.Repeat("* x\r\n", n) + "a1 OK begin TLS\r\n")
}

// imapLongGreet builds an IMAP greeting "* OK " + k a's + CRLF. The wire line
// is 7+k bytes, so k lands the greeting length on both sides of maxLineBytes.
func imapLongGreet(k int) []byte {
	return []byte("* OK " + strings.Repeat("a", k) + "\r\n")
}

// FuzzIMAPReply feeds arbitrary bytes to the IMAP reply reader (imapStartTLS).
// It must not panic, and may only return a bounded error or success.
func FuzzIMAPReply(f *testing.F) {
	f.Add([]byte("* OK ready\r\na1 OK begin TLS\r\n"))
	f.Add([]byte("* OK ready\r\n* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n"))
	f.Add([]byte("* BYE\r\n"))
	f.Add([]byte(""))
	// Line count: at the limit, one over, one under.
	f.Add(imapReply(maxReplyLines - 1))
	f.Add(imapReply(maxReplyLines))
	f.Add(imapReply(maxReplyLines - 2))
	// Line length: the longest greeting that fits the buffer, one byte over,
	// and a line whose trimmed length exceeds maxLineBytes.
	f.Add(imapLongGreet(maxLineBytes - 7))
	f.Add(imapLongGreet(maxLineBytes - 6))
	f.Add(imapLongGreet(maxLineBytes + 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = imapStartTLS(discardConn{}, fuzzReader(b))
	})
}

// pop3LongGreet builds a POP3 greeting "+OK " + k a's + CRLF. The wire line is
// 6+k bytes, so k lands the greeting length on both sides of maxLineBytes.
func pop3LongGreet(k int) []byte {
	return []byte("+OK " + strings.Repeat("a", k) + "\r\n")
}

// FuzzPOP3Reply feeds arbitrary bytes to the POP3 reply reader (pop3StartTLS).
// It must not panic, and may only return a bounded error or success.
func FuzzPOP3Reply(f *testing.F) {
	f.Add([]byte("+OK ready\r\n+OK begin TLS\r\n"))
	f.Add([]byte("-ERR\r\n"))
	f.Add([]byte("+OK\r\n-ERR no\r\n"))
	f.Add([]byte(""))
	// Line length: the longest greeting that fits the buffer, one byte over,
	// and a line whose trimmed length exceeds maxLineBytes.
	f.Add(pop3LongGreet(maxLineBytes - 6))
	f.Add(pop3LongGreet(maxLineBytes - 5))
	f.Add(pop3LongGreet(maxLineBytes + 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = pop3StartTLS(discardConn{}, fuzzReader(b))
	})
}

// rdpRaw builds a TPKT packet whose header claims a total length of n bytes,
// carrying a Connection Confirm and an RDP negotiation response when n is
// large enough for them, so packets on both sides of the reader's length
// bounds can be built.
func rdpRaw(n int) []byte {
	b := make([]byte, max(n, 4))
	b[0] = 0x03
	binary.BigEndian.PutUint16(b[2:], uint16(n)) // #nosec G115 -- the seeds pass small fixed sizes
	if n >= 6 {
		b[5] = 0xd0 // X.224 Connection Confirm (body[1])
	}
	if n >= 19 {
		neg := b[11:]
		neg[0] = rdpNegRsp
		neg[2] = 8
		binary.LittleEndian.PutUint32(neg[4:8], 1) // PROTOCOL_SSL
	}
	return b
}

// FuzzRDPReply feeds arbitrary bytes to the RDP answer reader (rdpStartTLS).
// It must not panic, and on success the claimed TPKT length is within the
// reader's bounds.
func FuzzRDPReply(f *testing.F) {
	f.Add(rdpRaw(19))  // a valid short reply
	f.Add(rdpRaw(11))  // at the lower bound
	f.Add(rdpRaw(10))  // one under the lower bound
	f.Add(rdpRaw(12))  // one over the lower bound
	f.Add(rdpRaw(512)) // at the upper bound
	f.Add(rdpRaw(511)) // one under the upper bound
	f.Add(rdpRaw(513)) // one over the upper bound
	f.Add(rdpRaw(4))   // header claims a length equal to the header itself
	f.Add(rdpRaw(0))   // header claims a length smaller than the header
	f.Add([]byte("HTTP/1.1 400 Bad\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		if err := rdpStartTLS(discardConn{}, fuzzReader(b)); err != nil {
			return
		}
		// Success means the reply was well-formed; its TPKT length must then
		// be within the reader's bounds.
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 11 || n > 512 {
			t.Fatalf("rdpStartTLS succeeded with TPKT length %d", n)
		}
	})
}

// FuzzPostgresReply feeds arbitrary bytes to the PostgreSQL answer reader
// (postgresStartTLS). It reads a single reply byte, so it has no length limit;
// it must simply not panic, and answer or fail for every byte.
func FuzzPostgresReply(f *testing.F) {
	f.Add([]byte("S"))
	f.Add([]byte("N"))
	f.Add([]byte("E"))
	f.Add([]byte("X"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = postgresStartTLS(discardConn{}, fuzzReader(b))
	})
}
