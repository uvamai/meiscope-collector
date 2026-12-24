package buffer

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// A segment file:
//
//	stamp (fsutil.Stamp), stream name (64 bytes, zero padded), number (8),
//	key number (4), SHA-256 of the epoch (32) and of the owner (32),
//	nonce (12), GCM tag over all of that (16), CRC-32 of all of that (4)
//
// and then records, each
//
//	length (4), CRC-32 of the length (4), nonce (12), AES-256-GCM ciphertext
//
// Integers are big endian. The number is the sequence number of the first
// record; the others follow without a gap, so a missing record is noticed. The
// additional data of a record is its sequence number and the SHA-256 of the
// header, so no record can be moved, not within its segment either.
//
// The checksums tell damage from a wrong key; the key protects against changes.
const (
	segmentText   = "MSCPSEGM"
	positionText  = "MSCPPOSN"
	formatNumber  = 1
	segmentSuffix = ".seg"
	positionName  = "position"
	maxStreamName = 64
	nonceSize     = 12
	tagSize       = 16
	fieldsSize    = fsutil.StampSize + maxStreamName + 8 + 4 + 2*sha256.Size
	headerSize    = fieldsSize + nonceSize + tagSize + 4
	frameSize     = 8
	recordExtra   = frameSize + nonceSize + tagSize
	positionSize  = fsutil.StampSize + 8 + 4
)

var errWrongKey = errors.New("not encrypted with this key")

type header struct {
	stream       string
	number       uint64
	key          uint32
	epoch, owner [sha256.Size]byte
}

type record struct {
	At  time.Time          `json:"at"`
	Obs submit.Observation `json:"obs"`
}

func segmentName(number uint64) string { return fmt.Sprintf("%020d%s", number, segmentSuffix) }

// segmentNumber is the number in a file name that segmentName made.
func segmentNumber(name string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimSuffix(name, segmentSuffix), 10, 64)
	return n, err == nil && n > 0 && name == segmentName(n)
}

func addCRC(b []byte) []byte { return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b)) }

func checkCRC(b []byte) bool {
	n := len(b) - 4
	return binary.BigEndian.Uint32(b[n:]) == crc32.ChecksumIEEE(b[:n])
}

func sealHeader(aead cipher.AEAD, h header) ([]byte, error) {
	b := make([]byte, 0, headerSize)
	b = append(b, fsutil.Stamp(segmentText, formatNumber)...)
	b = append(b, h.stream...)
	b = append(b, make([]byte, maxStreamName-len(h.stream))...)
	b = binary.BigEndian.AppendUint64(b, h.number)
	b = binary.BigEndian.AppendUint32(b, h.key)
	b = append(b, h.epoch[:]...)
	b = append(b, h.owner[:]...)
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	tag := aead.Seal(nil, nonce, nil, b)
	return addCRC(append(append(b, nonce...), tag...)), nil
}

// openHeader returns fsutil.ErrUnsupported, fsutil.ErrDamaged or errWrongKey
// when b is not the header of a readable segment. With errWrongKey, which is
// also for a key that is not in keys, the header is what the file says.
func openHeader(keys map[uint32]key, b []byte) (header, error) {
	var h header
	if err := fsutil.CheckStamp(b, segmentText, formatNumber); err != nil {
		return h, err
	}
	if len(b) < headerSize || !checkCRC(b[:headerSize]) {
		return h, fsutil.ErrDamaged
	}
	f := b[fsutil.StampSize:]
	h.stream = string(bytes.TrimRight(f[:maxStreamName], "\x00"))
	f = f[maxStreamName:]
	h.number = binary.BigEndian.Uint64(f)
	h.key = binary.BigEndian.Uint32(f[8:])
	copy(h.epoch[:], f[12:])
	copy(h.owner[:], f[12+sha256.Size:])
	k, ok := keys[h.key]
	if !ok {
		return h, errWrongKey
	}
	if _, err := k.aead.Open(nil, b[fieldsSize:fieldsSize+nonceSize], b[fieldsSize+nonceSize:headerSize-4], b[:fieldsSize]); err != nil {
		return h, errWrongKey
	}
	return h, nil
}

// sealer encrypts and opens the records of one segment.
type sealer struct {
	aead cipher.AEAD
	head [sha256.Size]byte
}

func (s sealer) aad(seq uint64) []byte {
	return append(binary.BigEndian.AppendUint64(nil, seq), s.head[:]...)
}

// seal appends the record with the plain text pt to b.
func (s sealer) seal(b []byte, seq uint64, pt []byte) ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	n := binary.BigEndian.AppendUint32(nil, uint32(nonceSize+len(pt)+tagSize)) //nolint:gosec // bounded by maxRecord
	b = append(append(b, addCRC(n)...), nonce...)
	return s.aead.Seal(b, nonce, pt, s.aad(seq)), nil
}

// plain returns the plain text of a record.
func (s sealer) plain(seq uint64, body []byte) ([]byte, error) {
	if s.aead == nil {
		return nil, errWrongKey
	}
	return s.aead.Open(nil, body[:nonceSize], body[nonceSize:], s.aad(seq))
}

func (s sealer) open(seq uint64, body []byte) (record, error) {
	var rec record
	pt, err := s.plain(seq, body)
	if err != nil {
		return rec, err
	}
	return rec, json.Unmarshal(pt, &rec)
}

// readAt fills b from f; a file that ends before is reported as io.EOF only.
func readAt(f io.ReaderAt, b []byte, off int64) error {
	n, err := f.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	return err
}

// frame reads the length of the record at off. torn means that the file ends
// here with nothing, or with a record that was never completely written; broken
// that there is no way to the next record.
func frame(f io.ReaderAt, off, size int64) (n int64, torn, broken bool, err error) {
	if size-off < frameSize {
		return 0, true, false, nil
	}
	b := make([]byte, frameSize)
	if err := readAt(f, b, off); err != nil {
		return 0, false, false, err
	}
	n = int64(binary.BigEndian.Uint32(b))
	if checkCRC(b) && n >= nonceSize+tagSize && n <= maxRecord {
		return n, size-off-frameSize < n, false, nil
	}
	torn, err = unfinished(f, off, off+frameSize, size)
	return 0, torn, !torn, err
}

// unfinished says whether the write of what lies from off to end did not reach
// the disk completely, although the file has its new size: then the disk sector
// with its last byte, and all that follows, holds zeros. Encrypted data does
// not look like that.
func unfinished(f io.ReaderAt, off, end, size int64) (bool, error) {
	const sector = 512
	off = max(off, (end-1)/sector*sector)
	b := make([]byte, 64<<10)
	for ; off < size; off += int64(len(b)) {
		b = b[:min(int64(len(b)), size-off)]
		if err := readAt(f, b, off); err != nil {
			return false, err
		}
		if len(bytes.Trim(b, "\x00")) > 0 {
			return false, nil
		}
	}
	return true, nil
}

// readPosition returns the last delivered sequence number.
func readPosition(b []byte) (uint64, error) {
	if err := fsutil.CheckStamp(b, positionText, formatNumber); err != nil {
		return 0, err
	}
	if len(b) != positionSize || !checkCRC(b) {
		return 0, fsutil.ErrDamaged
	}
	return binary.BigEndian.Uint64(b[fsutil.StampSize:]), nil
}

func writePosition(fsys fsutil.FS, dir string, seq uint64) error {
	b := binary.BigEndian.AppendUint64(fsutil.Stamp(positionText, formatNumber), seq)
	return fsutil.Replace(fsys, filepath.Join(dir, positionName), addCRC(b))
}
