package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// CountFile is the file in the state directory that counts refused sign-ins,
// so that the limit holds over restarts and for every process on the host. It
// holds no secret.
const CountFile = "vault-signin.state"

// countLock is the lock of CountFile. A file of its own, so that the count file
// is only ever written in place and never seen empty.
const countLock = "vault-signin.lock"

// Layout of the count file: a stamp, the fields, zeros, and a SHA-256 over all
// that comes before it.
const (
	countSize   = 512
	countText   = "MSVLTSGN"
	countFormat = 1
	countSum    = countSize - sha256.Size
)

// moment is a point in time as the count file keeps it. boot names the start
// of the machine and up is the time since then, so that setting the clock
// changes neither. Without a boot id (Windows, macOS, or files that cannot be
// read) up comes from the time of day, and within one process from the
// monotonic clock. wall is the time of day, for messages only.
type moment struct {
	boot [16]byte
	up   time.Duration
	wall time.Time
}

// since is the time from m to now, and false when it cannot be known because
// the machine started again or the time since start went backwards.
func (m moment) since(now moment) (time.Duration, bool) {
	if m.boot != now.boot || now.up < m.up {
		return 0, false
	}
	return now.up - m.up, true
}

// signInState is the content of the count file.
type signInState struct {
	// Refusals is the number of refused sign-ins in a row with less than
	// capGap between them. Every try counts as refused until it has
	// clearly succeeded.
	Refusals uint32
	// Series is the number of refusals with the same secret id and setup
	// since the last success: after the first one the next try comes after
	// retryFirst, after later ones after retryEvery.
	Series uint32
	// Forbidden: the last one was answered with 403.
	Forbidden bool
	// Server: the last one was answered with 500 or 503, so a ready
	// health check may bring the next try forward.
	Server bool
	// Last is the time of the last refusal.
	Last moment
	// ValueMark and SetupMark recognise the same secret id and the same
	// setup without holding either; zero without a mark key.
	ValueMark [32]byte
	SetupMark [32]byte
}

const (
	flagForbidden = 1 << iota
	flagServer
)

func (s signInState) encode() []byte {
	b := make([]byte, 0, countSize)
	b = append(b, fsutil.Stamp(countText, countFormat)...)
	b = binary.BigEndian.AppendUint32(b, s.Refusals)
	b = binary.BigEndian.AppendUint32(b, s.Series)
	var flags uint32
	if s.Forbidden {
		flags |= flagForbidden
	}
	if s.Server {
		flags |= flagServer
	}
	b = binary.BigEndian.AppendUint32(b, flags)
	b = append(b, s.Last.boot[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(s.Last.up))    //nolint:gosec // a duration since start is not negative
	b = binary.BigEndian.AppendUint64(b, uint64(wallNanos(s))) //nolint:gosec // the bits are kept as they are
	b = append(b, s.ValueMark[:]...)
	b = append(b, s.SetupMark[:]...)
	b = append(b, make([]byte, countSum-len(b))...)
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

func wallNanos(s signInState) int64 {
	if s.Last.wall.IsZero() {
		return 0
	}
	return s.Last.wall.UnixNano()
}

// errCountDamaged is a count file whose size or checksum is wrong.
var errCountDamaged = errors.New("damaged")

// decodeState reads a count file. A file of a newer version is
// fsutil.ErrUnsupported: it is not changed.
func decodeState(b []byte) (signInState, error) {
	var s signInState
	if len(b) != countSize {
		if err := fsutil.CheckStamp(b, countText, countFormat); errors.Is(err, fsutil.ErrUnsupported) {
			return s, err
		}
		return s, errCountDamaged
	}
	if err := fsutil.CheckStamp(b, countText, countFormat); err != nil {
		if errors.Is(err, fsutil.ErrUnsupported) {
			return s, err
		}
		return s, errCountDamaged
	}
	sum := sha256.Sum256(b[:countSum])
	if !bytes.Equal(sum[:], b[countSum:]) {
		return s, errCountDamaged
	}
	r := b[fsutil.StampSize:]
	s.Refusals = binary.BigEndian.Uint32(r)
	s.Series = binary.BigEndian.Uint32(r[4:])
	flags := binary.BigEndian.Uint32(r[8:])
	if flags&^(flagForbidden|flagServer) != 0 || s.Refusals > 1000 || s.Series > 1_000_000 {
		return signInState{}, errCountDamaged
	}
	s.Forbidden, s.Server = flags&flagForbidden != 0, flags&flagServer != 0
	r = r[12:]
	copy(s.Last.boot[:], r)
	s.Last.up = time.Duration(binary.BigEndian.Uint64(r[16:])) //nolint:gosec // written by encode
	if w := int64(binary.BigEndian.Uint64(r[24:])); w != 0 {   //nolint:gosec // written by encode
		s.Last.wall = time.Unix(0, w)
	}
	r = r[32:]
	copy(s.ValueMark[:], r)
	copy(s.SetupMark[:], r[32:])
	return s, nil
}
