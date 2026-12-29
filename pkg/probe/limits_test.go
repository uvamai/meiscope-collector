package probe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// The reader limits below are pinned as plain numbers, not as the constants
// the readers use. A limit that is too strict would lose findings; one that
// is too loose would read past what the exchange may hold. Changing the
// constant in the reader must fail one of these tests, so the pinned number
// and the constant have to be changed together.

// lineReader builds the buffered reader production uses for a pre-TLS
// exchange, over the given server bytes. SMTP, IMAP and POP3 all read their
// lines through readLine on a reader of this size.
func lineReader(s string) *bufio.Reader {
	return bufio.NewReaderSize(strings.NewReader(s), maxLineBytes)
}

// TestReadLineLimit pins the line-length limit of the pre-TLS readers (SMTP,
// IMAP and POP3): a line of exactly the limit, including its newline, is
// accepted; one byte longer is refused.
func TestReadLineLimit(t *testing.T) {
	atLimit := strings.Repeat("x", 2047) + "\n"   // 2048 bytes with the newline
	overLimit := strings.Repeat("x", 2048) + "\n" // 2049 bytes with the newline
	got, err := readLine(lineReader(atLimit))
	if err != nil || got != strings.Repeat("x", 2047) {
		t.Fatalf("line at the limit: %d bytes, err %v", len(got), err)
	}
	if _, err := readLine(lineReader(overLimit)); !errors.Is(err, errLineTooLong) {
		t.Fatalf("line over the limit: err %v, want %v", err, errLineTooLong)
	}
}

// TestReadSMTPReplyLineCount pins the number of lines an SMTP reply may have:
// exactly the limit (with the last line ending the reply) is accepted; one
// line more is refused.
func TestReadSMTPReplyLineCount(t *testing.T) {
	atLimit := strings.Repeat("220-x\r\n", 99) + "220 done\r\n"    // 100 lines
	overLimit := strings.Repeat("220-x\r\n", 100) + "220 done\r\n" // 101 lines
	code, _, err := readSMTPReply(lineReader(atLimit))
	if err != nil || code != 220 {
		t.Fatalf("reply at the line limit: code %d, err %v", code, err)
	}
	if _, _, err := readSMTPReply(lineReader(overLimit)); !errors.Is(err, errTooManyLines) {
		t.Fatalf("reply over the line limit: err %v, want %v", err, errTooManyLines)
	}
}

// TestReadBERElementSizeLimit pins the size of one BER element (the LDAP
// StartTLS response): a body of exactly the limit is accepted; one byte more
// is refused.
func TestReadBERElementSizeLimit(t *testing.T) {
	got, err := readBERElement(bufio.NewReader(bytes.NewReader(berElement(0x30, 65536))))
	if err != nil || len(got) != 5+65536 {
		t.Fatalf("element at the limit: %d bytes, err %v", len(got), err)
	}
	if _, err := readBERElement(bufio.NewReader(bytes.NewReader(berElement(0x30, 65537)))); err == nil {
		t.Fatal("element over the limit was accepted")
	}
}

// tdsPacketRaw builds a TDS packet with total length n (header included).
func tdsPacketRaw(n int) []byte {
	p := make([]byte, n)
	p[0], p[1], p[6] = tdsPrelogin, tdsStatusEOM, 1
	binary.BigEndian.PutUint16(p[2:], uint16(n)) // #nosec G115 -- test lengths are small
	return p
}

// TestReadTDSPacketSizeLimit pins the size of one TDS packet: a packet of
// exactly the limit (header plus the largest payload) is accepted; one byte
// more is refused.
func TestReadTDSPacketSizeLimit(t *testing.T) {
	typ, payload, err := readTDSPacket(bytes.NewReader(tdsPacketRaw(tdsHeaderLen + 4096)))
	if err != nil || typ != tdsPrelogin || len(payload) != 4096 {
		t.Fatalf("packet at the limit: %d payload bytes, err %v", len(payload), err)
	}
	if _, _, err := readTDSPacket(bytes.NewReader(tdsPacketRaw(tdsHeaderLen + 4097))); err == nil {
		t.Fatal("packet over the limit was accepted")
	}
}

// mysqlPacketRaw builds a MySQL packet with the given payload length.
func mysqlPacketRaw(n int) []byte {
	p := []byte{byte(n), byte(n >> 8), byte(n >> 16), 1} //nolint:gosec // G115: n is a small test number
	return append(p, make([]byte, n)...)
}

// TestReadMySQLPacketSizeLimit pins the size of one MySQL packet: a payload
// of exactly the limit is accepted; one byte more is refused.
func TestReadMySQLPacketSizeLimit(t *testing.T) {
	seq, payload, err := readMySQLPacket(bufio.NewReader(bytes.NewReader(mysqlPacketRaw(1024))))
	if err != nil || seq != 1 || len(payload) != 1024 {
		t.Fatalf("packet at the limit: %d payload bytes, err %v", len(payload), err)
	}
	if _, _, err := readMySQLPacket(bufio.NewReader(bytes.NewReader(mysqlPacketRaw(1025)))); err == nil {
		t.Fatal("packet over the limit was accepted")
	}
}

// TestReadTDSPacketUnderLimit guards the lower bound: a packet shorter than
// its own header is refused, and the reader never reports a negative payload.
func TestReadTDSPacketUnderLimit(t *testing.T) {
	if _, _, err := readTDSPacket(bytes.NewReader([]byte{0x12, 0x01, 0x00, 0x07, 0, 0, 1, 0})); err == nil {
		t.Fatal("packet shorter than the header was accepted")
	}
}

// TestReadMySQLPacketUnderLimit guards the lower bound: a zero-length packet
// is refused.
func TestReadMySQLPacketUnderLimit(t *testing.T) {
	if _, _, err := readMySQLPacket(bufio.NewReader(bytes.NewReader([]byte{0, 0, 0, 1}))); err == nil {
		t.Fatal("zero-length packet was accepted")
	}
}
