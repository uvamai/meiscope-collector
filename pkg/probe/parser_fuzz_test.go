package probe

import (
	"bufio"
	"bytes"
	"testing"
)

// fuzzReader wraps arbitrary bytes in a bufio.Reader with the line buffer
// startTLS uses. The parsers' own length checks must bound what they read, so
// the input is not pre-capped here beyond the 1 MiB the fuzz body skips.
func fuzzReader(b []byte) *bufio.Reader {
	return bufio.NewReaderSize(bytes.NewReader(b), maxLineBytes)
}

// FuzzReadSMTPReply feeds arbitrary bytes to the SMTP reply reader. It must
// not panic, and when it succeeds the reply is bounded by maxReplyLines lines
// of at most maxLineBytes each.
func FuzzReadSMTPReply(f *testing.F) {
	f.Add([]byte("220 ready\r\n"))
	f.Add([]byte("220-fake.example.test ESMTP\r\n220 ready\r\n"))
	f.Add([]byte("250-"))
	f.Add([]byte(""))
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
// must not panic, and on success the element is bounded by the header and at
// most maxPreTLSBytes of body.
func FuzzReadBERElement(f *testing.F) {
	f.Add([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x82, 0x01})
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		out, err := readBERElement(fuzzReader(b))
		if err != nil {
			return
		}
		if len(out) > maxPreTLSBytes+6 {
			t.Fatalf("BER element of %d bytes", len(out))
		}
	})
}

// FuzzReadTDSPacket feeds arbitrary bytes to the TDS packet reader. It must
// not panic, and on success the payload is bounded by tdsMaxPacketBytes.
func FuzzReadTDSPacket(f *testing.F) {
	f.Add(tdsPacket(tdsTabularResult, 1, []byte{tdsOptTerminator}))
	f.Add(tdsPacket(tdsPrelogin, 1, nil))
	f.Add([]byte(""))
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
