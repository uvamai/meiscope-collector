package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// fuzzReader wraps arbitrary bytes in a bufio.Reader with the line buffer
// startTLS uses. The parsers' own length checks must bound what they read, so
// the input is not pre-capped here beyond the 1 MiB the fuzz body skips.
func fuzzReader(b []byte) *bufio.Reader {
	return bufio.NewReaderSize(bytes.NewReader(b), maxLineBytes)
}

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
