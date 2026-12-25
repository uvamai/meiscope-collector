// Package buffer is the collector's local observation buffer (FR-DISC-033,
// NFR-AVAIL-003): when the core is unreachable, observations are kept on
// disk, encrypted, for up to 72 hours and replayed in order when it is back.
//
// Layout in Dir:
//
//	buffer.log  append-only records: seq (8 bytes, big endian), length
//	            (4 bytes), then nonce and AES-256-GCM ciphertext of the JSON
//	            record; the seq is the additional data, so records cannot be
//	            reordered or swapped undetected
//	acked.json  the highest seq the core has accepted, written atomically
//	held.log, held-acked.json
//	            the same two files for held observations (below)
//
// Delivery is at least once and in order: a batch is acknowledged on disk
// right after the core accepts it, so a restart replays only what the core
// has not accepted. Only a crash between the core's answer and that write
// resends one batch, which the core counts as duplicates.
//
// Held observations: a core whose switch for local-store observations is off
// rejects each of them although nothing is wrong with it
// (submit.Rejection.Withheld). Flush moves those to held.log, so that they
// neither block what is behind them nor get lost, and Release sends them once
// the core takes them. They do not expire with MaxAge. While any are held,
// Enqueue takes no further local-store observations (submit.ErrWithheld; the
// adapter keeps its cursor), so held.log holds at most what was in the
// buffer when the core first refused.
package buffer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// Defaults.
const (
	DefaultMaxAge   = 72 * time.Hour
	DefaultMaxBytes = 512 << 20
	KeySize         = 32
	headerSize      = 12
	maxRecord       = 16 << 20
	logName         = "buffer.log"
	ackName         = "acked.json"
	heldLogName     = "held.log"
	heldAckName     = "held-acked.json"
)

// ErrFull is returned by Enqueue when the buffer is at its size bound; the
// caller keeps its data (an adapter does not advance its cursor) and tries
// again later.
var ErrFull = errors.New("observation buffer is full")

// Options configure a buffer.
type Options struct {
	Dir string
	// Key holds the 32-byte AES-256-GCM key (the bytes, not base64); it comes
	// from the credential source and is never written to disk by the buffer.
	Key      credential.Secret
	MaxAge   time.Duration
	MaxBytes int64
	Clock    clock.Clock
	Log      *slog.Logger
}

// Submitter sends observations to the core (submit.Client).
type Submitter interface {
	Submit(ctx context.Context, obs []submit.Observation) (submit.Result, error)
}

type entry struct {
	seq uint64
	at  time.Time
	off int64 // record start
	n   int64 // record length including header
}

type record struct {
	Seq uint64             `json:"seq"`
	At  time.Time          `json:"at"`
	Obs submit.Observation `json:"obs"`
}

// Buffer is a durable, bounded, encrypted FIFO of observations.
type Buffer struct {
	opts Options
	aead cipher.AEAD
	// logName, ackName and label (additional data of the records) tell the
	// two parts of a buffer apart.
	logName, ackName, label string
	// held keeps the observations the core has switched off; nil in the held
	// part itself.
	held *Buffer

	mu      sync.Mutex
	f       *os.File
	size    int64
	pending []entry
	acked   uint64
	nextSeq uint64
	expired int
	corrupt int
}

// Open opens or creates the buffer in opts.Dir, recovering from a torn
// final record left by a crash and skipping corrupt records (see scan).
func Open(opts Options) (*Buffer, error) {
	if len(opts.Key.Reveal()) != KeySize {
		return nil, fmt.Errorf("buffer key must be %d bytes", KeySize)
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = DefaultMaxAge
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultMaxBytes
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	blk, err := aes.NewCipher([]byte(opts.Key.Reveal()))
	if err != nil {
		return nil, err
	}
	opts.Key = credential.Secret{} // from here on only the cipher needs it
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("buffer dir: %w", err)
	}
	b := &Buffer{opts: opts, aead: aead, logName: logName, ackName: ackName, label: "meiscope-buffer-v1"}
	if err := b.load(); err != nil {
		return nil, err
	}
	// Room for twice the bound: a whole buffer moved to held.log always fits
	// (its records differ by a few bytes), and nothing is added after that.
	opts.MaxBytes *= 2
	b.held = &Buffer{opts: opts, aead: aead, logName: heldLogName, ackName: heldAckName, label: "meiscope-held-v1"}
	if err := b.held.load(); err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("held observations: %w", err)
	}
	return b, nil
}

// load reads the part's files.
func (b *Buffer) load() error {
	if err := b.loadAck(); err != nil {
		return err
	}
	if err := b.scan(); err != nil {
		if b.f != nil {
			_ = b.f.Close()
			b.f = nil
		}
		return err
	}
	return nil
}

// Close closes the buffer files.
func (b *Buffer) Close() error {
	var heldErr error
	if b.held != nil {
		heldErr = b.held.Close()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f == nil {
		return heldErr
	}
	err := b.f.Close()
	b.f = nil
	return errors.Join(err, heldErr)
}

// Held returns the number of observations kept because the core has them
// switched off; they are not part of Depth.
func (b *Buffer) Held() int { return b.held.Depth() }

// Depth returns the number of observations waiting for the core.
func (b *Buffer) Depth() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.pending)
}

// Expired returns how many observations were dropped for age since Open.
func (b *Buffer) Expired() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.expired
}

// Corrupt returns how many records Open skipped because they did not
// authenticate (each was one lost observation).
func (b *Buffer) Corrupt() int {
	n := 0
	if b.held != nil {
		n = b.held.Corrupt()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.corrupt + n
}

// Files are the names of the files a buffer keeps in its directory.
func Files() []string { return []string{logName, ackName, heldLogName, heldAckName} }

func (b *Buffer) path(name string) string { return filepath.Join(b.opts.Dir, name) }

func (b *Buffer) loadAck() error {
	raw, err := os.ReadFile(b.path(b.ackName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	var a struct {
		Acked uint64 `json:"acked"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return fmt.Errorf("buffer %s: %w", b.ackName, err)
	}
	b.acked = a.Acked
	return nil
}

// scan reads the record headers, authenticating every unacknowledged
// record.
//
//   - A record whose framing is intact (a plausible length and a complete
//     body) but that does not authenticate is skipped by its length, counted
//     (Corrupt) and logged: one damaged record does not cost the valid
//     records after it. Skipped records left at the end of the log are
//     truncated with the tail.
//   - A header with an impossible length, or a body cut short, means the
//     framing cannot be followed: everything from there is truncated, as a
//     torn tail left by a crash is, and logged as an error when complete
//     records are lost with it.
//   - When no record authenticates at all, the key is wrong: Open fails
//     rather than discard data.
func (b *Buffer) scan() error {
	f, err := os.OpenFile(b.path(b.logName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	b.f = f
	b.nextSeq = b.acked + 1
	var off, goodEnd int64 // goodEnd: the end of the last authenticated record
	var firstErr error
	authenticated, skipped := 0, 0
	var skippedBytes int64
	framingBroken := false
	hdr := make([]byte, headerSize)
	for {
		if _, err := f.ReadAt(hdr, off); err != nil {
			break // EOF or a torn header
		}
		seq := binary.BigEndian.Uint64(hdr[:8])
		n := int64(binary.BigEndian.Uint32(hdr[8:]))
		if n <= 0 || n > maxRecord {
			framingBroken = true
			break
		}
		body := make([]byte, n)
		if _, err := f.ReadAt(body, off+headerSize); err != nil {
			break // a torn final record
		}
		rec, err := b.open(seq, body)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			skipped++
			skippedBytes += headerSize + n
			off += headerSize + n
			continue
		}
		authenticated++
		if seq > b.acked {
			b.pending = append(b.pending, entry{seq: seq, at: rec.At, off: off, n: headerSize + n})
		}
		if seq >= b.nextSeq {
			b.nextSeq = seq + 1
		}
		off += headerSize + n
		goodEnd = off
	}
	if authenticated == 0 && skipped > 0 {
		return fmt.Errorf("buffer: no record decrypts (wrong buffer key?): %w", firstErr)
	}
	if skipped > 0 {
		b.corrupt = skipped
		b.opts.Log.Error("buffer: skipped records that do not authenticate; their observations are lost",
			"records", skipped, "bytes", skippedBytes, "error", firstErr)
	}
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	if fi.Size() > goodEnd {
		if framingBroken {
			b.opts.Log.Error("buffer: a record header is unreadable, so the records after it cannot be found; dropping the rest of the log",
				"offset", off, "bytes", fi.Size()-goodEnd)
		} else {
			b.opts.Log.Warn("buffer: dropping a torn or corrupt tail", "bytes", fi.Size()-goodEnd)
		}
		if err := f.Truncate(goodEnd); err != nil {
			return fmt.Errorf("buffer: %w", err)
		}
	}
	b.size = goodEnd
	return nil
}

func (b *Buffer) aad(seq uint64) []byte {
	a := make([]byte, 8, 8+len(b.label))
	binary.BigEndian.PutUint64(a, seq)
	return append(a, b.label...)
}

func (b *Buffer) seal(rec record) ([]byte, error) {
	pt, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := b.aead.Seal(nonce, nonce, pt, b.aad(rec.Seq))
	if len(ct) > maxRecord {
		return nil, fmt.Errorf("observation too large to buffer (%d bytes)", len(ct))
	}
	out := make([]byte, headerSize, headerSize+len(ct))
	binary.BigEndian.PutUint64(out[:8], rec.Seq)
	binary.BigEndian.PutUint32(out[8:], uint32(len(ct))) //nolint:gosec // bounded by maxRecord
	return append(out, ct...), nil
}

func (b *Buffer) open(seq uint64, body []byte) (record, error) {
	ns := b.aead.NonceSize()
	if len(body) < ns {
		return record{}, errors.New("short record")
	}
	pt, err := b.aead.Open(nil, body[:ns], body[ns:], b.aad(seq))
	if err != nil {
		return record{}, err
	}
	var rec record
	if err := json.Unmarshal(pt, &rec); err != nil {
		return record{}, err
	}
	if rec.Seq != seq {
		return record{}, errors.New("sequence mismatch")
	}
	return rec, nil
}

// Enqueue appends observations durably (written and synced) in order. It
// refuses the whole call, writing nothing, when any observation carries
// private-key armour (submit.ErrPrivateKeyMaterial): a key must not reach
// the disk either.
//
// While observations are held, it takes the others in obs and returns
// submit.ErrWithheld for the local-store ones: the caller keeps its data.
func (b *Buffer) Enqueue(_ context.Context, obs []submit.Observation) error {
	if err := submit.CheckObservations(obs); err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	if b.Held() > 0 {
		if local, others := submit.SplitLocalStore(obs); len(local) > 0 {
			if len(others) > 0 {
				if err := b.append(others); err != nil {
					return err
				}
			}
			return submit.ErrWithheld
		}
	}
	return b.append(obs)
}

// append writes checked observations at the end of the log.
func (b *Buffer) append(obs []submit.Observation) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f == nil {
		return errors.New("buffer is closed")
	}
	b.expireLocked()
	now := b.opts.Clock.Now().UTC()
	recs := make([][]byte, 0, len(obs))
	total := int64(0)
	for i, o := range obs {
		r, err := b.seal(record{Seq: b.nextSeq + uint64(i), At: now, Obs: o}) //nolint:gosec // i >= 0
		if err != nil {
			return err
		}
		recs = append(recs, r)
		total += int64(len(r))
	}
	if b.size+total > b.opts.MaxBytes {
		if err := b.compactLocked(); err != nil {
			return err
		}
		if b.size+total > b.opts.MaxBytes {
			return fmt.Errorf("%w (%d observations, %d bytes)", ErrFull, len(b.pending), b.size)
		}
	}
	data := make([]byte, 0, total)
	ents := make([]entry, 0, len(recs))
	off := b.size
	for i, r := range recs {
		ents = append(ents, entry{seq: b.nextSeq + uint64(i), at: now, off: off, n: int64(len(r))}) //nolint:gosec // i >= 0
		data = append(data, r...)
		off += int64(len(r))
	}
	if _, err := b.f.WriteAt(data, b.size); err != nil {
		_ = b.f.Truncate(b.size)
		return fmt.Errorf("buffer write: %w", err)
	}
	if err := b.f.Sync(); err != nil {
		_ = b.f.Truncate(b.size)
		return fmt.Errorf("buffer sync: %w", err)
	}
	b.size = off
	b.nextSeq += uint64(len(recs))
	b.pending = append(b.pending, ents...)
	return nil
}

// expireLocked drops observations buffered longer than MaxAge (a prefix,
// as records are in time order). Held observations do not expire: they wait
// for a decision at the core, not for its return.
func (b *Buffer) expireLocked() {
	if b.held == nil {
		return
	}
	cut := b.opts.Clock.Now().Add(-b.opts.MaxAge)
	i := 0
	for i < len(b.pending) && b.pending[i].at.Before(cut) {
		i++
	}
	if i == 0 {
		return
	}
	last := b.pending[i-1].seq
	if err := b.ackLocked(last); err != nil {
		b.opts.Log.Error("buffer: could not drop expired observations", "error", err)
		return
	}
	b.expired += i
	b.opts.Log.Warn("buffer: dropped observations older than the buffer window", "observations", i, "max_age", b.opts.MaxAge.String())
}

func (b *Buffer) ackLocked(seq uint64) error {
	raw, err := json.Marshal(map[string]uint64{"acked": seq})
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(b.path(b.ackName), raw); err != nil {
		return err
	}
	b.acked = seq
	i := 0
	for i < len(b.pending) && b.pending[i].seq <= seq {
		i++
	}
	b.pending = b.pending[i:]
	return nil
}

// compactLocked rewrites the log with only the unacknowledged records.
func (b *Buffer) compactLocked() error {
	start := b.size
	if len(b.pending) > 0 {
		start = b.pending[0].off
	}
	if start == 0 {
		return nil
	}
	rest := make([]byte, b.size-start)
	if _, err := b.f.ReadAt(rest, start); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("buffer compact: %w", err)
	}
	if err := b.f.Close(); err != nil {
		return err
	}
	b.f = nil
	if err := fsutil.WriteFileAtomic(b.path(b.logName), rest); err != nil {
		return fmt.Errorf("buffer compact: %w", err)
	}
	f, err := os.OpenFile(b.path(b.logName), os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("buffer compact: %w", err)
	}
	b.f = f
	for i := range b.pending {
		b.pending[i].off -= start
	}
	b.size -= start
	return nil
}

// FlushResult sums what a Flush delivered.
type FlushResult struct {
	Sent       int
	Accepted   int
	Duplicates int
	// Rejected counts the final rejections, Reasons the same by reason
	// (submit.Rejection.Reason).
	Rejected int
	Reasons  map[string]int
	// Held counts the observations moved to the held ones.
	Held      int
	Remaining int
}

// Add adds the counts of o, except Remaining.
func (f *FlushResult) Add(o FlushResult) {
	f.Sent += o.Sent
	f.Accepted += o.Accepted
	f.Duplicates += o.Duplicates
	f.Rejected += o.Rejected
	f.Held += o.Held
	for reason, k := range o.Reasons {
		if f.Reasons == nil {
			f.Reasons = map[string]int{}
		}
		f.Reasons[reason] += k
	}
}

// Release offers the held observations to the core again: the oldest one
// alone, then, once the core has taken it, the rest like Flush. It stops
// without an error, keeping them, when the core still has them switched off.
// It makes no request when none are held.
func (b *Buffer) Release(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	return b.held.flush(ctx, sub, batch)
}

// Flush replays the buffered observations in order, at most batch (1..1000)
// per request, acknowledging each batch on disk as soon as the core accepts
// it. It stops at the first failure (after the submitter's own retries),
// keeping that batch and everything after it. Observations the core
// rejects individually are acknowledged too: resending them cannot succeed.
// The exception is submit.Rejection.Withheld: those are written to the held
// observations before the batch is acknowledged. A crash between the two
// sends them twice, which the core counts as duplicates.
func (b *Buffer) Flush(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	return b.flush(ctx, sub, batch)
}

// flush is Flush for the buffer and Release for its held part.
func (b *Buffer) flush(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	if batch <= 0 || batch > submit.MaxBatch {
		batch = submit.MaxBatch
	}
	size := batch
	if b.held == nil {
		size = 1
	}
	var res FlushResult
	for {
		b.mu.Lock()
		b.expireLocked()
		n := min(size, len(b.pending))
		ents := append([]entry(nil), b.pending[:n]...)
		obs, err := b.readLocked(ents)
		b.mu.Unlock()
		if err != nil {
			return res, err
		}
		if n == 0 {
			break
		}
		r, err := sub.Submit(ctx, obs)
		if err != nil {
			res.Remaining = b.Depth()
			return res, fmt.Errorf("buffer flush: %w", err)
		}
		// The whole answer is checked before anything is held, logged or
		// acknowledged because of it.
		check := submit.NewIndexCheck(n)
		for _, rj := range r.Rejected {
			if err := check.Add(rj.Index); err != nil {
				res.Remaining = b.Depth()
				return res, fmt.Errorf("buffer flush: %w", err)
			}
		}
		var hold []submit.Observation
		for _, rj := range r.Rejected {
			switch {
			case rj.Withheld(&obs[rj.Index]):
				hold = append(hold, obs[rj.Index])
			case rj.Known():
				// An unknown code is logged once by the submitter, not per observation.
				b.opts.Log.Warn("observation rejected by the core", "code", rj.Code, "message", rj.Message)
			}
		}
		if len(hold) > 0 {
			if b.held == nil {
				break // still switched off: they stay where they are
			}
			if err := b.held.append(hold); err != nil {
				res.Remaining = b.Depth()
				return res, fmt.Errorf("keep observations the core has switched off: %w", err)
			}
		}
		b.mu.Lock()
		err = b.ackLocked(ents[len(ents)-1].seq)
		if err == nil && (len(b.pending) == 0 || b.pending[0].off > b.size/2) {
			err = b.compactLocked()
		}
		b.mu.Unlock()
		if err != nil {
			return res, fmt.Errorf("buffer ack: %w", err)
		}
		delete(r.Reasons, submit.LocalStoreDisabled) // counted as Held
		res.Add(FlushResult{
			Sent: n, Accepted: r.Accepted, Duplicates: r.Duplicates,
			Rejected: len(r.Rejected) - len(hold), Held: len(hold), Reasons: r.Reasons,
		})
		size = batch
	}
	res.Remaining = b.Depth()
	return res, nil
}

func (b *Buffer) readLocked(ents []entry) ([]submit.Observation, error) {
	out := make([]submit.Observation, 0, len(ents))
	for _, e := range ents {
		body := make([]byte, e.n-headerSize)
		if _, err := b.f.ReadAt(body, e.off+headerSize); err != nil {
			return nil, fmt.Errorf("buffer read: %w", err)
		}
		rec, err := b.open(e.seq, body)
		if err != nil {
			return nil, fmt.Errorf("buffer read seq %d: %w", e.seq, err)
		}
		out = append(out, rec.Obs)
	}
	return out, nil
}
