package fsutil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

// Every binary state file begins with a stamp: text that says what the file is
// (8 bytes), the number of its format and a CRC-32 over both. This beginning
// never changes in a later version, whatever follows it, so that each version
// can tell a file of a newer one from a damaged one.
const (
	StampSize = 16
	stampText = 8
)

var (
	// ErrUnsupported means that a file is intact but has a format this version
	// does not know. Such a file is not read further, changed or deleted.
	ErrUnsupported = errors.New("written by another version of the collector")
	// ErrDamaged means that a file does not begin with an intact stamp.
	ErrDamaged = errors.New("damaged")
)

// Stamp returns the beginning of a file; text has 8 bytes.
func Stamp(text string, format uint32) []byte {
	b := make([]byte, stampText, StampSize)
	copy(b, text)
	b = binary.BigEndian.AppendUint32(b, format)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// CheckStamp checks the beginning of a file that this version writes with
// text and format.
func CheckStamp(b []byte, text string, format uint32) error {
	if len(b) < StampSize || string(b[:stampText]) != text ||
		binary.BigEndian.Uint32(b[12:]) != crc32.ChecksumIEEE(b[:12]) {
		return ErrDamaged
	}
	if got := binary.BigEndian.Uint32(b[stampText:]); got != format {
		return fmt.Errorf("%w (format %d, this version knows %d)", ErrUnsupported, got, format)
	}
	return nil
}
