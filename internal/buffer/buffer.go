// Package buffer is the collector's local observation buffer: when the core is unreachable, observations are kept on
// disk, encrypted, for up to 72 hours and replayed in order when it is back.
//
// Layout in Dir:
//
//	<stream>/<number>.seg  a segment: a header, then records (segment.go).
//	                       Closed at 16 MiB and never changed after that
//	<stream>/position      the last delivered record, replaced atomically
//	<stream>.held/         the same for held observations (below)
//	key-<n>                a key, with Options.OwnKeys (keys.go)
//	unreadable/            damaged segments and keys, at most 64 MiB for 72
//	                       hours; nothing is kept in metadata-only mode
//
// Every source of observations can have its own stream (Named); the methods of
// Buffer itself use the stream "main". There is no compaction: delivered data
// goes away by deleting whole segments.
//
// Delivery is at least once and in order within a stream: a batch is
// acknowledged on disk right after the core accepts it, so a restart replays
// only what the core has not accepted. Only a crash between the core's answer
// and that write resends one batch, which the core counts as duplicates.
//
// Mode: every segment names the privacy mode and key of its records
// (Options.Policy). When metadata-only mode was set up and the buffer has keys of
// its own, Open changes what waits in the clear to the form of the mode, under a
// new key, before anything can be sent (switchMode in keys.go).
//
// A damaged file costs only what it held. A file that is intact but has a
// format this version does not know, and the files buffer.log and held.log of
// versions up to 0.4, make Open fail with fsutil.ErrUnsupported and are not
// touched.
//
// Held observations: a core whose switch for local-store observations is off
// rejects each of them although nothing is wrong with it
// (submit.Rejection.Withheld). Flush moves those to the held stream, so that
// they neither block what is behind them nor get lost, and Release sends them
// once the core takes them. They do not expire with MaxAge. While any are held,
// Enqueue takes no further local-store observations (submit.ErrWithheld; the
// adapter keeps its cursor), so the held stream has at most what was in the
// buffer when the core first refused.
package buffer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// Defaults.
const (
	DefaultMaxAge   = 72 * time.Hour
	DefaultMaxBytes = 512 << 20
	KeySize         = 32
	maxRecord       = 16 << 20
	maxSegment      = 16 << 20
	maxUnreadable   = 64 << 20
	mainStream      = "main"
	heldSuffix      = ".held"
	unreadableDir   = "unreadable"
	reserveName     = "reserve" // see writePosition
)

var (
	// ErrFull is returned by Enqueue when the buffer is at its size bound; the
	// caller keeps its data (an adapter does not advance its cursor) and tries
	// again later.
	ErrFull = errors.New("observation buffer is full")
	// ErrOtherOwner is returned by Open when the directory holds observations
	// of another Owner. They are not sent or changed.
	ErrOtherOwner = errors.New("the buffer holds observations of another collector identity; nothing was sent or changed. Use the identity that collected them, or move the buffer directory away: then they are not sent")
	// ErrOtherMode is returned by Open when the directory holds observations of
	// another Policy, or of the same mode with another key. They are not sent or
	// changed.
	ErrOtherMode = errors.New("the buffer holds observations collected in another privacy mode or with another hostname key; nothing was sent or changed. Set the mode and the key back until they are sent, or move the buffer directory away: then they are not sent")
	// ErrDiscard is returned by Open when Options.BeforeDiscard or the deletion
	// after it has failed. The next Open goes on.
	ErrDiscard = errors.New("observations of another privacy mode or hostname key could not be dropped, so nothing is sent or collected")
	// ErrClearWaits is returned by Open in metadata-only mode when observations
	// wait in the clear and the buffer cannot change them, because its key comes
	// from the credentials. They are not sent or changed.
	ErrClearWaits = errors.New("the buffer holds observations with readable names from before metadata-only mode was set up, and its key comes from the credentials, so they cannot be changed here; nothing was sent or changed. Go back to the earlier mode until they are sent, or move the buffer directory away: then they are not sent")
	// ErrDiskLow is returned by Enqueue when the disk has too little free
	// space (DiskLow). As with ErrFull nothing was taken: the caller keeps its
	// data (an adapter does not advance its cursor) and tries again later. Going
	// on with Flush is right, because that makes room.
	ErrDiskLow = errors.New("the disk is nearly full; the caller keeps its data and tries again later")

	errClosed = errors.New("buffer is closed")
	// ErrNoRoom is returned by Rekey and FinishRekey when the disk has no room
	// for the key change. The buffer stays open and works. New observations go
	// under the new key, if it was made already; the old key stays on disk as
	// long as KeyChangePending says so.
	ErrNoRoom = errors.New("not enough free space to finish the key change; the old key is kept for the old segments")
)

// Options configure a buffer.
type Options struct {
	Dir string
	// Key holds the 32-byte AES-256-GCM key (the bytes, not base64); it comes
	// from the credential source and is never written to disk by the buffer.
	Key credential.Secret
	// OwnKeys, instead of Key, lets the buffer make its keys itself and keep
	// them in Dir.
	OwnKeys bool
	// Policy is the mode the observations are collected in. Enqueue brings them
	// into its form before they are written, and its epoch is in every segment.
	// Segments of another one are refused, except readable ones in metadata-only
	// mode with OwnKeys, which Open changes, and those that BeforeDiscard lets go.
	// There is no buffer without it.
	Policy privacy.Policy
	// BeforeDiscard lets Open delete observations that were collected in another
	// mode or with another hostname key and cannot be brought into the present
	// form. It is called once before the first one is deleted, and has to make
	// durable that their sources are read again: they are lost otherwise. After an
	// error of it nothing is deleted. Without it Open returns ErrOtherMode.
	BeforeDiscard func() error
	// Owner says whose observations these are. It is written into every
	// segment, and segments of another one are refused.
	Owner    string
	MaxAge   time.Duration
	MaxBytes int64 // of all streams together, in file size
	Clock    clock.Clock
	Log      *slog.Logger
	// Lock is statedir.DataLock of another directory, which the caller holds
	// and gives back after Close. Without it Open takes the one in Dir.
	Lock *statedir.Lock

	fs fsutil.FS // for tests; the real one by default
	// FreeSpace returns the free and total bytes of the file system that holds
	// a directory, as an unprivileged user sees them, and whether that is
	// known. The real one by default.
	FreeSpace func(dir string) (free, total uint64, ok bool)
}

// Submitter sends observations to the core (submit.Client).
type Submitter interface {
	Submit(ctx context.Context, obs []submit.Observation) (submit.Result, error)
}

// Buffer is a durable, bounded, encrypted store of observations. Its own
// methods are those of the stream "main".
type Buffer struct {
	*Stream
	opts         Options
	fs           fsutil.FS
	epoch, owner [sha256.Size]byte
	// hashing: Policy is not the one that sends names as they are.
	hashing bool
	// switching: Open found readable data from before the mode, and Open must not
	// succeed before none is left.
	switching    bool
	switched     int // observations that waited, and what the mode took away of them
	switchCounts privacy.Counts
	segmentBytes int64
	maxBytes     [2]int64 // by Stream.kind

	mu      sync.Mutex // for everything below and the streams
	streams map[string]*Stream
	used    [2]int64
	key     key             // the current one
	keys    map[uint32]key  // all that can be used
	lastKey uint32          // the highest number of a key file
	named   map[uint32]bool // numbers that segments name which no key opened
	closed  bool
	started bool
	// rewriting: a key change is under way (rewrite).
	rewriting bool
	lock      *statedir.Lock // nil: the caller's, or given back

	// freeUnknown remembers that the unknown free space was logged once.
	freeUnknown bool
	// reserveMissing: the reserve has to be written; reserveLogged: that it
	// could not be was logged.
	reserveMissing, reserveLogged bool
	reserveTemps                  []string // what a crash left while it was written
}

// Open opens or creates the buffer in opts.Dir (see Stream.load for damage).
// Until Close, or until the process ends, no other process can open it: Open
// returns an error with statedir.ErrLocked at once.
//
// The buffer is opened by the service only, which owns the directory, so it
// reads and writes through plain paths. A command that may run as root and
// touches the buffer has to go through internal/statedir first: in a
// directory another user can change, a path is not safe for root.
func Open(opts Options) (*Buffer, error) {
	if !opts.Policy.Valid() {
		return nil, fmt.Errorf("buffer: %w", privacy.ErrNoPolicy)
	}
	if opts.OwnKeys && !opts.Key.Empty() {
		return nil, errors.New("a buffer that makes its own keys takes none")
	}
	if !opts.OwnKeys && len(opts.Key.Reveal()) != KeySize {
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
	testDisk := opts.fs != nil // no directory that could hold a lock
	if !testDisk {
		opts.fs = fsutil.OS{}
	}
	if opts.FreeSpace == nil {
		opts.FreeSpace = fsutil.FreeSpace
	}
	keys := map[uint32]key{}
	if !opts.OwnKeys {
		aead, err := newAEAD([]byte(opts.Key.Reveal()))
		if err != nil {
			return nil, err
		}
		keys[0] = key{aead: aead}
		opts.Key = credential.Secret{} // from here on only the cipher needs it
	}
	b := &Buffer{
		opts: opts, fs: opts.fs, keys: keys, key: keys[0], named: map[uint32]bool{},
		epoch: sha256.Sum256([]byte(opts.Policy.Epoch())), owner: sha256.Sum256([]byte(opts.Owner)),
		hashing: opts.Policy.Epoch() != privacy.ClearEpoch,
		// A quarter, so that a small buffer gets space back before it is empty.
		segmentBytes: min(maxSegment, opts.MaxBytes/4),
		// Held ones have room for twice the bound: a whole buffer moved there
		// always fits (its records differ by a few bytes), and nothing is added
		// after that.
		maxBytes: [2]int64{opts.MaxBytes, 2 * opts.MaxBytes},
		streams:  map[string]*Stream{},
	}
	if err := fsutil.MkdirAll(b.fs, opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("buffer dir: %w", err)
	}
	if opts.Lock == nil && !testDisk {
		var err error
		if b.lock, err = lockDir(opts.Dir); err != nil {
			return nil, err
		}
	}
	if err := b.start(); err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("buffer: %w", err)
	}
	return b, nil
}

// lockDir takes the lock in dir. It is not in a directory that is ever
// replaced or removed: that would leave two processes with a lock each.
func lockDir(dir string) (*statedir.Lock, error) {
	d, err := statedir.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("buffer dir: %w", err)
	}
	defer func() { _ = d.Close() }() // the lock stays
	l, err := d.Lock(context.Background(), statedir.DataLock, statedir.Exclusive, 0)
	if errors.Is(err, statedir.ErrLocked) {
		return nil, fmt.Errorf("the buffer in %s is in use by the collector service or another command: %w", dir, err)
	}
	if err != nil {
		return nil, fmt.Errorf("buffer: %w", err)
	}
	return l, nil
}

// start takes over what is on disk. Until everything was looked at, nothing is
// changed.
func (b *Buffer) start() error {
	var damaged []uint32
	var temps []string
	var err error
	if b.opts.OwnKeys {
		if damaged, temps, err = b.readKeys(); err != nil {
			return err
		}
	}
	all, err := b.survey()
	if err != nil {
		return err
	}
	if b.hashing {
		if err := b.pruneUnreadable(); err != nil { // it can hold readable names, and room
			return err
		}
	}
	if b.opts.OwnKeys {
		if err := b.settleKeys(all, damaged, temps); err != nil {
			return err
		}
	}
	if err := b.discard(all); err != nil {
		return fmt.Errorf("%w: %w", ErrDiscard, err)
	}
	if b.opts.OwnKeys {
		if err := b.switchMode(all); err != nil {
			return b.switchError(err)
		}
	}
	b.Stream = b.stream(mainStream)
	for _, f := range all {
		s := b.stream(strings.TrimSuffix(f.name, heldSuffix))
		if strings.HasSuffix(f.name, heldSuffix) {
			s = s.held
		}
		if err := s.load(f); err != nil {
			return err
		}
	}
	if err := b.rewrite(); err != nil {
		if b.switching {
			return b.switchError(err)
		}
		if !errors.Is(err, ErrNoRoom) {
			return fmt.Errorf("key change not finished: %w", err)
		}
		b.opts.Log.Warn("buffer: " + KeyChangeWaits)
	}
	if b.switching {
		b.opts.Log.Info("buffer: what waited was changed to the form of metadata-only mode", "observations", b.switched)
		b.switchCounts.Log(context.Background(), b.opts.Log, b.switched)
		b.switching = false
	}
	b.started = true
	b.renewIdleKey()
	b.ensureReserve()
	return b.pruneUnreadable()
}

var streamName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

func validStream(name string) bool {
	return streamName.MatchString(name) && name != unreadableDir && name != reserveName && !strings.HasPrefix(name, keyPrefix)
}

// Named returns the stream with this name: up to 48 lower-case letters, digits,
// "-" and "_".
func (b *Buffer) Named(name string) (*Stream, error) {
	if !validStream(name) {
		return nil, fmt.Errorf("invalid buffer stream name %q", name)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stream(name), nil
}

func (b *Buffer) stream(name string) *Stream {
	s := b.streams[name]
	if s == nil {
		s = &Stream{b: b, name: name, next: 1, held: &Stream{b: b, name: name + heldSuffix, next: 1}}
		b.streams[name] = s
	}
	return s
}

// Close ends the use of the buffer and gives its lock back. From here on
// nothing is written: another process may have the buffer. An answer of the
// core that comes later is not noted, so those observations are sent again.
func (b *Buffer) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if b.lock == nil {
		return nil
	}
	l := b.lock
	b.lock = nil
	return l.Unlock()
}

// Held returns the number of observations kept because the core has them
// switched off; they are not part of Depth.
func (s *Stream) Held() int { return s.held.Depth() }

// Depth returns the number of observations waiting for the core.
func (s *Stream) Depth() int {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	return len(s.pending)
}

// Expired returns how many observations were dropped for age since Open.
func (s *Stream) Expired() int {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	return s.expired
}

// Corrupt returns how many observations are lost because their records are
// damaged or missing; at the end of a stream at least that many.
func (s *Stream) Corrupt() int {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	n := s.corrupt
	if s.held != nil {
		n += s.held.corrupt
	}
	return n
}

// Files are the names a buffer with only the stream "main" uses in its
// directory, beside its lock (statedir.DataLock).
func Files() []string {
	return []string{mainStream, mainStream + heldSuffix, unreadableDir, reserveName}
}

// Enqueue appends observations durably (written and synced) in order. It
// refuses the whole call, writing nothing, when any observation carries
// private-key armour (submit.ErrPrivateKeyMaterial): a key must not reach
// the disk either. What goes to the disk is in the form of Options.Policy; the
// observations that have none are left out and counted in the log.
//
// While observations are held, it takes the others in obs and returns
// submit.ErrWithheld for the local-store ones: the caller keeps its data.
func (s *Stream) Enqueue(ctx context.Context, obs []submit.Observation) error {
	if err := submit.CheckObservations(obs); err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	collected := len(obs)
	obs, counts, err := s.b.opts.Policy.Apply(obs)
	if err != nil {
		return fmt.Errorf("buffer: %w", err)
	}
	counts.Log(ctx, s.b.opts.Log, collected)
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if s.b.closed {
		return errClosed
	}
	s.expire()
	s.dropDelivered()
	if len(obs) > 0 && s.b.diskLow() {
		return ErrDiskLow
	}
	s.b.ensureReserve()
	if len(s.held.pending) > 0 {
		if local, others := submit.SplitLocalStore(obs); len(local) > 0 {
			if err := s.append(others); err != nil {
				return err
			}
			return submit.ErrWithheld
		}
	}
	return s.append(obs)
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
func (s *Stream) Release(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	return s.held.flush(ctx, sub, batch)
}

// Flush replays the buffered observations in order, at most batch (1..1000)
// per request, acknowledging each batch on disk as soon as the core accepts
// it. It stops at the first failure (after the submitter's own retries),
// keeping that batch and everything after it. Observations the core
// rejects individually are acknowledged too: resending them cannot succeed.
// The exception is submit.Rejection.Withheld: those are written to the held
// observations before the batch is acknowledged. A crash between the two
// sends them twice, which the core counts as duplicates.
func (s *Stream) Flush(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	return s.flush(ctx, sub, batch)
}

// flush is Flush for the buffer and Release for its held part.
func (s *Stream) flush(ctx context.Context, sub Submitter, batch int) (FlushResult, error) {
	if batch <= 0 || batch > submit.MaxBatch {
		batch = submit.MaxBatch
	}
	size := batch
	if s.held == nil {
		size = 1
	}
	var res FlushResult
	for {
		s.b.mu.Lock()
		if s.b.closed {
			s.b.mu.Unlock()
			return res, errClosed
		}
		s.expire()
		ents := slices.Clone(s.pending[:min(size, len(s.pending))])
		obs, damaged, err := s.read(ents)
		s.b.mu.Unlock()
		if err != nil {
			return res, err
		}
		if len(ents) == 0 {
			break
		}
		// A later version can be stricter than the one that wrote the record. The
		// gate of the client would refuse it then, and everything behind it with it.
		collected := len(obs)
		obs, counts, err := s.b.opts.Policy.Apply(obs)
		if err != nil {
			return res, fmt.Errorf("buffer flush: %w", err)
		}
		last, n := ents[len(ents)-1].seq, len(obs)
		if n == 0 { // all of them damaged, or without a form in the mode
			if err := s.acknowledge(last, damaged); err != nil {
				return res, err
			}
			counts.Log(ctx, s.b.opts.Log, collected)
			continue
		}
		r, err := sub.Submit(ctx, obs)
		if err != nil {
			res.Remaining = s.Depth()
			return res, fmt.Errorf("buffer flush: %w", err)
		}
		// The whole answer is checked before anything is held, logged or
		// acknowledged because of it.
		check := submit.NewIndexCheck(n)
		for _, rj := range r.Rejected {
			if err := check.Add(rj.Index); err != nil {
				res.Remaining = s.Depth()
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
				s.b.opts.Log.Warn("observation rejected by the core", "code", rj.Code, "message", rj.Message)
			}
		}
		if len(hold) > 0 {
			if s.held == nil {
				break // still switched off: they stay where they are
			}
			if err := s.held.hold(hold); err != nil {
				res.Remaining = s.Depth()
				return res, fmt.Errorf("keep observations the core has switched off: %w", err)
			}
		}
		if err := s.acknowledge(last, damaged); err != nil {
			return res, err
		}
		counts.Log(ctx, s.b.opts.Log, collected)
		delete(r.Reasons, submit.LocalStoreDisabled) // counted as Held
		res.Add(FlushResult{
			Sent: n, Accepted: r.Accepted, Duplicates: r.Duplicates,
			Rejected: len(r.Rejected) - len(hold), Held: len(hold), Reasons: r.Reasons,
		})
		size = batch
	}
	res.Remaining = s.Depth()
	return res, nil
}

// acknowledge makes seq the last delivered record. The damaged records before
// it count as lost now and not at each attempt.
func (s *Stream) acknowledge(seq uint64, damaged int) error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	if s.b.closed {
		return errClosed
	}
	if seq <= s.acked {
		return nil // expired meanwhile
	}
	if err := s.ack(seq); err != nil {
		return fmt.Errorf("buffer ack: %w", err)
	}
	if damaged > 0 {
		s.corrupt += damaged
		s.logError("records are damaged; their observations are lost", "records", damaged)
	}
	return nil
}

// hold is append for the held stream.
func (s *Stream) hold(obs []submit.Observation) error {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	return s.append(obs)
}
