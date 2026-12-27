package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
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

// probeSeed is one fuzz corpus entry and its expected outcome. refuse marks a
// seed known to lie over (or under) a documented reader limit, which the reader
// must therefore reject; the fuzz body asserts that a refuse seed is never
// accepted, so removing a limit fails the plain `go test` run without -fuzz.
type probeSeed struct {
	name   string
	data   []byte
	refuse bool  // refuse: the seed must be rejected with any error
	accept bool  // accept: the seed must be accepted (nil error)
	want   error // want: the seed must be rejected with this error
}

// addSeeds registers each seed's bytes in the fuzz corpus.
func addSeeds(f *testing.F, seeds []probeSeed) {
	for _, s := range seeds {
		f.Add(s.data)
	}
}

// refuseSeed returns the seed that must reject b, or nil when b is an ordinary
// (random) fuzz input with no fixed expectation.
func refuseSeed(seeds []probeSeed, b []byte) *probeSeed {
	for i := range seeds {
		if seeds[i].refuse && bytes.Equal(seeds[i].data, b) {
			return &seeds[i]
		}
	}
	return nil
}

// matchSeed returns the seed whose bytes equal b, or nil.
func matchSeed(seeds []probeSeed, b []byte) *probeSeed {
	for i := range seeds {
		if bytes.Equal(seeds[i].data, b) {
			return &seeds[i]
		}
	}
	return nil
}

// checkSeed asserts that err is the outcome s expects: accept means nil, want
// means the error must wrap want, and refuse means any non-nil error.
func checkSeed(t *testing.T, s *probeSeed, err error, what string) {
	t.Helper()
	switch {
	case s.accept:
		if err != nil {
			t.Fatalf("%s refused %s: %v", what, s.name, err)
		}
	case s.want != nil:
		if !errors.Is(err, s.want) {
			t.Fatalf("%s %s: %v, want %v", what, s.name, err, s.want)
		}
	case s.refuse:
		if err == nil {
			t.Fatalf("%s accepted %s", what, s.name)
		}
	}
}

// smtpReplyLines builds an n-line SMTP reply: n-1 continuation lines "220-"
// and a final "220 " line, each well under maxLineBytes.
func smtpReplyLines(n int) []byte {
	return []byte(strings.Repeat("220-\r\n", n-1) + "220 ok\r\n")
}

// smtpLongLine builds a one-line SMTP reply "220 " + a's + CRLF whose wire
// length (including CRLF) is wire bytes; the trimmed line is two bytes short.
func smtpLongLine(wire int) []byte {
	return []byte("220 " + strings.Repeat("a", wire-6) + "\r\n")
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
// not panic, must reject a refuse seed, and on success the reply is bounded by
// maxReplyLines lines of at most maxLineBytes each.
func FuzzReadSMTPReply(f *testing.F) {
	seeds := []probeSeed{
		{name: "ready", data: []byte("220 ready\r\n")},
		{name: "multi", data: []byte("220-fake.example.test ESMTP\r\n220 ready\r\n")},
		{name: "continuation only", data: []byte("250-")},
		{name: "empty", data: []byte("")},
		// Line count: at the limit, one over, one under. maxReplyLines is 100,
		// so a 101-line reply must be refused.
		{name: "line count at limit", data: smtpReplyLines(100)},
		{name: "line count one over", data: smtpReplyLines(101), refuse: true},
		{name: "line count one under", data: smtpReplyLines(99)},
		// Line length: at the limit, one over, one under. maxLineBytes is 2048,
		// so a 2049-byte wire line must be refused (the reader buffers at most
		// maxLineBytes).
		{name: "line at limit", data: smtpLongLine(2048)},
		{name: "line one over", data: smtpLongLine(2049), refuse: true},
		{name: "line one under", data: smtpLongLine(2047)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, lines, err := readSMTPReply(fuzzReader(b))
		if s := refuseSeed(seeds, b); s != nil {
			if err == nil {
				t.Fatalf("readSMTPReply accepted %s", s.name)
			}
			return
		}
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
// must not panic, must reject a refuse seed, and on success the element body
// is at most maxPreTLSBytes.
func FuzzReadBERElement(f *testing.F) {
	seeds := []probeSeed{
		{name: "valid", data: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}},
		{name: "indefinite", data: []byte{0x30, 0x80}},
		{name: "truncated long form", data: []byte{0x30, 0x82, 0x01}},
		{name: "empty", data: []byte("")},
		// Element size: at the limit, one over, one under. maxPreTLSBytes is
		// 65536 (64 KiB), so a 65537-byte body must be refused.
		{name: "element at limit", data: berElement(0x30, 65536)},
		{name: "element one over", data: berElement(0x30, 65537), refuse: true},
		{name: "element one under", data: berElement(0x30, 65535)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		out, err := readBERElement(fuzzReader(b))
		if s := refuseSeed(seeds, b); s != nil {
			if err == nil {
				t.Fatalf("readBERElement accepted %s", s.name)
			}
			return
		}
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
// not panic, must reject a refuse seed, and on success the payload is bounded
// by tdsMaxPacketBytes.
func FuzzReadTDSPacket(f *testing.F) {
	seeds := []probeSeed{
		{name: "tabular", data: tdsPacket(tdsTabularResult, 1, []byte{tdsOptTerminator})},
		{name: "prelogin", data: tdsPacket(tdsPrelogin, 1, nil)},
		{name: "empty", data: []byte("")},
		// Lower bound: the 8-byte header is the smallest valid length; a header
		// that claims 7 or fewer bytes must be refused.
		{name: "length at lower bound", data: tdsRaw(8)},
		{name: "length one over lower bound", data: tdsRaw(9)},
		{name: "length one under lower bound", data: tdsRaw(7), refuse: true},
		{name: "length below header", data: tdsRaw(4), refuse: true},
		// Upper bound: the payload is at most tdsMaxPacketBytes (4096), so the
		// total length is at most 4096 + 8 = 4104; one over must be refused.
		{name: "length at upper bound", data: tdsRaw(4104)},
		{name: "length one over upper bound", data: tdsRaw(4105), refuse: true},
		{name: "length one under upper bound", data: tdsRaw(4103)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, payload, err := readTDSPacket(bytes.NewReader(b))
		if s := refuseSeed(seeds, b); s != nil {
			if err == nil {
				t.Fatalf("readTDSPacket accepted %s", s.name)
			}
			return
		}
		if err != nil {
			return
		}
		if len(payload) > tdsMaxPacketBytes {
			t.Fatalf("TDS payload of %d bytes", len(payload))
		}
	})
}

// FuzzReadMySQLPacket feeds arbitrary bytes to the MySQL packet reader. It
// must not panic, must reject a refuse seed, and on success the payload is
// 1..1024 bytes.
func FuzzReadMySQLPacket(f *testing.F) {
	seeds := []probeSeed{
		{name: "greeting", data: mysqlGreeting(0xffff)},
		{name: "short", data: []byte{5, 0, 0, 0, 0xff, 0x6a, 0x04, 'H', 'o'}},
		{name: "empty", data: []byte("")},
		// Lower bound: one byte of payload is the smallest valid packet; a
		// header that claims zero must be refused.
		{name: "payload at lower bound", data: mysqlRaw(1)},
		{name: "payload under lower bound", data: mysqlRaw(0), refuse: true},
		// Upper bound: the payload is at most 1024 bytes; one over must be
		// refused.
		{name: "payload at upper bound", data: mysqlRaw(1024)},
		{name: "payload one over upper bound", data: mysqlRaw(1025), refuse: true},
		{name: "payload one under upper bound", data: mysqlRaw(1023)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_, payload, err := readMySQLPacket(fuzzReader(b))
		if s := refuseSeed(seeds, b); s != nil {
			if err == nil {
				t.Fatalf("readMySQLPacket accepted %s", s.name)
			}
			return
		}
		if err != nil {
			return
		}
		if len(payload) < 1 || len(payload) > 1024 {
			t.Fatalf("MySQL packet payload of %d bytes", len(payload))
		}
	})
}

// imapReply builds an IMAP greeting "* OK" followed by n reply lines: n-1
// untagged "* x" lines and a tagged "a1 OK" reply, each line well under
// maxLineBytes. The tagged reply is the n-th line after the greeting.
func imapReply(n int) []byte {
	return []byte("* OK ready\r\n" + strings.Repeat("* x\r\n", n-1) + "a1 OK begin TLS\r\n")
}

// imapLongGreet builds an IMAP greeting "* OK " + a's + CRLF whose wire length
// (including CRLF) is wire bytes, followed by a valid tagged reply. The reply
// means an over-limit greeting that slips past the length check succeeds
// instead of failing for a different reason, so the check is actually tested.
func imapLongGreet(wire int) []byte {
	return []byte("* OK " + strings.Repeat("a", wire-7) + "\r\na1 OK begin TLS\r\n")
}

// FuzzIMAPReply feeds arbitrary bytes to the IMAP reply reader (imapStartTLS).
// It must not panic, must reject a refuse seed, and may only return a bounded
// error or success for any other input.
func FuzzIMAPReply(f *testing.F) {
	seeds := []probeSeed{
		{name: "ready", data: []byte("* OK ready\r\na1 OK begin TLS\r\n")},
		{name: "capability", data: []byte("* OK ready\r\n* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n")},
		{name: "bye", data: []byte("* BYE\r\n")},
		{name: "empty", data: []byte("")},
		// Line count: at the limit, one over, one under. maxReplyLines is 100,
		// so a 101-line reply must be refused.
		{name: "line count at limit", data: imapReply(100)},
		{name: "line count one over", data: imapReply(101), refuse: true},
		{name: "line count one under", data: imapReply(99)},
		// Line length: at the limit, one over, one under. maxLineBytes is 2048,
		// so a 2049-byte wire greeting must be refused.
		{name: "greeting at limit", data: imapLongGreet(2048)},
		{name: "greeting one over", data: imapLongGreet(2049), refuse: true},
		{name: "greeting one under", data: imapLongGreet(2047)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		err := imapStartTLS(discardConn{}, fuzzReader(b))
		if s := refuseSeed(seeds, b); s != nil && err == nil {
			t.Fatalf("imapStartTLS accepted %s", s.name)
		}
	})
}

// pop3LongGreet builds a POP3 greeting "+OK " + a's + CRLF whose wire length
// (including CRLF) is wire bytes, followed by a valid "+OK" reply. The reply
// means an over-limit greeting that slips past the length check succeeds
// instead of failing for a different reason, so the check is actually tested.
func pop3LongGreet(wire int) []byte {
	return []byte("+OK " + strings.Repeat("a", wire-6) + "\r\n+OK begin TLS\r\n")
}

// FuzzPOP3Reply feeds arbitrary bytes to the POP3 reply reader (pop3StartTLS).
// It must not panic, must reject a refuse seed, and may only return a bounded
// error or success for any other input.
func FuzzPOP3Reply(f *testing.F) {
	seeds := []probeSeed{
		{name: "ready", data: []byte("+OK ready\r\n+OK begin TLS\r\n")},
		{name: "err", data: []byte("-ERR\r\n")},
		{name: "ok then err", data: []byte("+OK\r\n-ERR no\r\n")},
		{name: "empty", data: []byte("")},
		// Line length: at the limit, one over, one under. maxLineBytes is 2048,
		// so a 2049-byte wire greeting must be refused.
		{name: "greeting at limit", data: pop3LongGreet(2048)},
		{name: "greeting one over", data: pop3LongGreet(2049), refuse: true},
		{name: "greeting one under", data: pop3LongGreet(2047)},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		err := pop3StartTLS(discardConn{}, fuzzReader(b))
		if s := refuseSeed(seeds, b); s != nil && err == nil {
			t.Fatalf("pop3StartTLS accepted %s", s.name)
		}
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

// rdpReply builds a 19-byte TPKT-framed X.224 data unit carrying a complete
// 8-byte RDP negotiation response. ver is the TPKT version byte, x224 the
// X.224 type byte (0xD0 Connection Confirm, 0xE0 Connection Request), typ the
// negotiation type byte and sel the selected protocol, so each field the
// reader switches on can be set to a valid or invalid value.
func rdpReply(ver, x224, typ byte, sel uint32) []byte {
	b := make([]byte, 19)
	b[0] = ver
	binary.BigEndian.PutUint16(b[2:], 19) // #nosec G115 -- fixed size
	b[5] = x224
	neg := b[11:]
	neg[0] = typ
	neg[2] = 8
	binary.LittleEndian.PutUint32(neg[4:8], sel)
	return b
}

// rdpShortNeg builds a TPKT-framed Connection Confirm whose RDP negotiation
// response is cut to n bytes (3 <= n < 8): the type and length fields are
// intact but the selected-protocol field is truncated, so only the 8-byte
// length check refuses it.
func rdpShortNeg(n int) []byte {
	b := make([]byte, 11+n)
	b[0] = 0x03
	binary.BigEndian.PutUint16(b[2:], uint16(11+n)) // #nosec G115 -- the seeds pass small fixed sizes
	b[5] = 0xd0
	neg := b[11:]
	neg[0] = rdpNegRsp
	neg[2] = 8
	return b
}

// FuzzRDPReply feeds arbitrary bytes to the RDP answer reader (rdpStartTLS).
// It must not panic, must reject a refuse seed, and on success the claimed
// TPKT length is within the reader's bounds.
func FuzzRDPReply(f *testing.F) {
	seeds := []probeSeed{
		// A complete answer is accepted: TPKT version 3, a Connection Confirm,
		// RDP_NEG_RSP selecting SSL.
		{name: "accept", data: rdpReply(0x03, 0xd0, rdpNegRsp, 1), accept: true},
		// TPKT version byte: only 3 is a TPKT header; any other version must
		// be refused.
		{name: "wrong version", data: rdpReply(0x00, 0xd0, rdpNegRsp, 1), refuse: true},
		// X.224 type: only a Connection Confirm (0xD0) is a negotiation reply;
		// a Connection Request (0xE0) with a valid negotiation must be refused.
		{name: "not a connection confirm", data: rdpReply(0x03, 0xe0, rdpNegRsp, 1), refuse: true},
		// Negotiation type: RDP_NEG_RSP is accepted above; RDP_NEG_FAILURE is
		// refused, and any other type byte is refused as malformed.
		{name: "negotiation failure", data: rdpReply(0x03, 0xd0, rdpNegFailure, 5), want: ErrSTARTTLSRefused},
		{name: "negotiation unknown type", data: rdpReply(0x03, 0xd0, 0x00, 1), refuse: true},
		// Negotiation length: the RDP_NEG structure is 8 bytes ("accept" above
		// is exactly 8); a 7-byte one must be refused.
		{name: "negotiation one under limit", data: rdpShortNeg(7), refuse: true},
		// TPKT length bounds.
		{name: "at lower bound", data: rdpRaw(11)},
		{name: "one over lower bound", data: rdpRaw(12)},
		// Lower bound: a TPKT length under 11 must be refused.
		{name: "one under lower bound", data: rdpRaw(10), refuse: true},
		{name: "at upper bound", data: rdpRaw(512)},
		{name: "one under upper bound", data: rdpRaw(511)},
		// Upper bound: a TPKT length over 512 must be refused.
		{name: "one over upper bound", data: rdpRaw(513), refuse: true},
		{name: "header equals header", data: rdpRaw(4), refuse: true},
		{name: "header under header", data: rdpRaw(0), refuse: true},
		{name: "http", data: []byte("HTTP/1.1 400 Bad\r\n\r\n")},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		err := rdpStartTLS(discardConn{}, fuzzReader(b))
		if s := matchSeed(seeds, b); s != nil {
			checkSeed(t, s, err, "rdpStartTLS")
			return
		}
		if err != nil {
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
// each seed has a fixed expected outcome and any other input must simply not
// panic.
func FuzzPostgresReply(f *testing.F) {
	seeds := []probeSeed{
		// 'S' means the server will speak TLS: the reply must be accepted.
		{name: "ssl", data: []byte("S"), accept: true},
		// Every other byte is refused, with its own outcome: 'N' (no TLS) and
		// 'E' (error) are distinct refusals, any other byte is malformed, and
		// an empty answer cannot be a reply.
		{name: "no ssl", data: []byte("N"), want: ErrSTARTTLSNotOffered},
		{name: "error", data: []byte("E"), want: ErrSTARTTLSRefused},
		{name: "unknown byte", data: []byte("X"), refuse: true},
		{name: "empty", data: []byte(""), refuse: true},
	}
	addSeeds(f, seeds)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		err := postgresStartTLS(discardConn{}, fuzzReader(b))
		if s := matchSeed(seeds, b); s != nil {
			checkSeed(t, s, err, "postgresStartTLS")
		}
	})
}
