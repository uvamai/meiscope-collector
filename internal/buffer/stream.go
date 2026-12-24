package buffer

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// segment is one file of a stream. Only the newest one is appended to.
type segment struct {
	number uint64 // sequence number of the first record
	end    uint64 // the one after the last record
	size   int64
	key    uint32
	sealer
	// err says why the header cannot be used (found by survey).
	err error
}

type entry struct {
	seq uint64
	at  time.Time
	seg *segment
	off int64 // of the encrypted part
	n   int64
}

// Stream is one FIFO of a Buffer: the observations of one source, with their
// own position and their own held ones. Its methods may be used concurrently.
type Stream struct {
	b    *Buffer
	name string
	// held keeps the observations the core has switched off; nil in a held
	// stream itself.
	held *Stream

	made    bool // the directory exists durably
	segs    []*segment
	untidy  bool // the newest segment does not end with a complete record
	pending []entry
	acked   uint64 // the last delivered record
	next    uint64 // the next record
	expired int
	corrupt int
}

func (s *Stream) dir() string              { return filepath.Join(s.b.opts.Dir, s.name) }
func (s *Stream) path(seg *segment) string { return filepath.Join(s.dir(), segmentName(seg.number)) }
func (s *Stream) fs() fsutil.FS            { return s.b.fs }
func (s *Stream) used() *int64             { return &s.b.used[s.kind()] }
func (s *Stream) logError(m string, a ...any) {
	s.b.opts.Log.Error("buffer: "+m, append(a, "stream", s.name)...)
}

// kind selects the size bound: 0 for waiting observations, 1 for held ones.
func (s *Stream) kind() int {
	if s.held == nil {
		return 1
	}
	return 0
}

// found is what survey finds in the directory of a stream.
type found struct {
	name     string
	segs     []*segment
	position []byte // nil: there is none
	temps    []string
}

// survey reads the beginning of every file below the buffer's directory and
// changes nothing. An error means that the buffer must not be used: a file
// that cannot be read, or one that another version, key or owner wrote.
func (b *Buffer) survey() ([]found, error) {
	top, err := b.fs.ReadDir(b.opts.Dir)
	if err != nil {
		return nil, err
	}
	var all []found
	wrongKey, usable := "", 0
	for _, d := range top {
		if d.Name() == "buffer.log" || d.Name() == "held.log" {
			return nil, unsupported(filepath.Join(b.opts.Dir, d.Name()), fsutil.ErrUnsupported)
		}
		if !d.IsDir() || !validStream(strings.TrimSuffix(d.Name(), heldSuffix)) {
			continue
		}
		f := found{name: d.Name()}
		dir := filepath.Join(b.opts.Dir, f.name)
		files, err := b.fs.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range files {
			path := filepath.Join(dir, e.Name())
			number, isSegment := segmentNumber(e.Name())
			switch {
			case isSegment:
				raw, size, err := b.readStart(path, headerSize)
				if err != nil {
					return nil, err
				}
				seg := &segment{number: number, size: size, sealer: sealer{head: sha256.Sum256(raw)}}
				var h header
				h, seg.err = openHeader(b.keys, raw)
				if (seg.err == nil || errors.Is(seg.err, errWrongKey)) && (h.key != 0) != b.opts.OwnKeys {
					return nil, fmt.Errorf("%s: written with the other kind of key (one from the credentials, or one of the buffer itself). Nothing was changed; use another directory", path)
				}
				seg.key, seg.aead = h.key, b.keys[h.key].aead
				switch {
				case errors.Is(seg.err, fsutil.ErrUnsupported):
					return nil, unsupported(path, seg.err)
				case errors.Is(seg.err, errWrongKey):
					wrongKey = path
				case seg.err == nil:
					usable++
					if h.epoch != b.epoch || h.owner != b.owner {
						return nil, fmt.Errorf("%s: %w", path, ErrOtherOwner)
					}
					if h.stream != f.name || h.number != number {
						seg.err = errors.New("belongs to another place")
					}
				}
				f.segs = append(f.segs, seg)
			case e.Name() == positionName:
				if f.position, _, err = b.readStart(path, positionSize+1); err != nil {
					return nil, err
				}
				if _, err := readPosition(f.position); errors.Is(err, fsutil.ErrUnsupported) {
					return nil, unsupported(path, err)
				}
			case strings.HasPrefix(e.Name(), "."+positionName+"-") || strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), segmentSuffix+"-"):
				f.temps = append(f.temps, path)
			}
		}
		if len(f.segs)+len(f.temps) > 0 || f.position != nil {
			slices.SortFunc(f.segs, func(a, b *segment) int { return cmp.Compare(a.number, b.number) })
			all = append(all, f)
		}
	}
	// One segment that opens proves the key; then the others are damaged. With
	// none, nothing may be touched: the right key opens them. A key of the
	// buffer itself is on this disk or nowhere.
	if !b.opts.OwnKeys && wrongKey != "" && usable == 0 {
		return nil, fmt.Errorf("%s: %w (wrong buffer key?)", wrongKey, errWrongKey)
	}
	return all, nil
}

func unsupported(path string, err error) error {
	return fmt.Errorf("%s: %w: it was not read or changed. Nothing is collected into or sent from this buffer until the file is moved away or the version that wrote it is installed", path, err)
}

// readStart reads up to n bytes and the size of a file.
func (b *Buffer) readStart(path string, n int64) ([]byte, int64, error) {
	f, err := b.fs.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	raw := make([]byte, min(n, st.Size()))
	return raw, st.Size(), readAt(f, raw, 0)
}

// load takes over what survey found.
//
// Records after the position that cannot be read are damage: they are counted
// (Corrupt) and logged, and everything else goes on. Leftovers before the
// position are not: a power loss can undo a part of the deletions, never the
// position.
func (s *Stream) load(f found) error {
	for _, t := range f.temps {
		if err := s.fs().Remove(t); err != nil {
			return err
		}
	}
	first := uint64(1)
	if len(f.segs) > 0 {
		first = f.segs[0].number
	}
	acked, err := readPosition(f.position)
	if err != nil {
		acked = first - 1
		if f.position != nil || first > 1 {
			s.logError("the position is missing or damaged; observations that were delivered may be sent again")
		}
	}
	s.acked, s.next = acked, acked+1
	unknown := uint64(0) // damage at the end, where the number of records is not known
	for i, seg := range f.segs {
		newest := i == len(f.segs)-1
		end := uint64(0)
		if !newest {
			end = f.segs[i+1].number
		}
		if !newest && end <= acked+1 {
			seg.err, seg.end = nil, end // delivered, whatever it holds
		}
		if seg.err != nil {
			if newest && seg.size < headerSize {
				s.untidy = true
				if err := s.fs().Remove(s.path(seg)); err != nil {
					return err
				}
				continue
			}
			if newest {
				s.untidy = true                      // the one before may end with damage
				if errors.Is(seg.err, errWrongKey) { // the records can be counted without it
					if end, _, _, err = s.walk(seg, 0, nil); err != nil {
						return err
					}
				} else {
					unknown++
				}
			}
			if err := s.b.setAside(s.path(seg), s.name+"-"+segmentName(seg.number)); err != nil {
				return err
			}
			s.logError("set a segment aside that cannot be read", "number", seg.number, "error", seg.err)
			s.next = max(s.next, seg.number, end)
			continue
		}
		if seg.end == 0 {
			broken, err := s.scan(seg, end)
			if err != nil {
				return err
			}
			if newest && broken {
				unknown++
			}
		}
		s.segs = append(s.segs, seg)
		*s.used() += seg.size
		s.next = max(s.next, seg.end)
	}
	if lost := s.next - acked - 1 - uint64(len(s.pending)) + unknown; lost > 0 {
		s.corrupt = int(lost) //nolint:gosec // a number of records
		s.logError("records are damaged or missing; their observations are lost", "records", lost)
	}
	// A loss right after the position is passed, so that it counts once.
	first = s.next
	if len(s.pending) > 0 {
		first = s.pending[0].seq
	}
	if first > s.acked+1 {
		return s.ack(first - 1)
	}
	s.dropDelivered()
	return nil
}

// scan finds the records of seg that wait for the core.
func (s *Stream) scan(seg *segment, end uint64) (broken bool, err error) {
	next, untidy, broken, err := s.walk(seg, end, func(seq uint64, off, n int64, pt []byte) {
		var rec record
		if seq > s.acked && pt != nil && json.Unmarshal(pt, &rec) == nil {
			s.pending = append(s.pending, entry{seq, rec.At, seg, off, n})
		}
	})
	s.untidy = untidy && end == 0
	seg.end = max(next, end)
	return broken, err
}

// walk calls visit, unless it is nil, for the records of seg up to the sequence
// number end, or to the end of the file when end is 0. The plain text is nil for
// a record that does not authenticate or has no content (rewriteSegment); it is passed by its length, so it does
// not cost the ones after it. walk returns the number after the last record,
// and whether something else than a record follows: the rest of an unfinished
// write, or damage (broken).
func (s *Stream) walk(seg *segment, end uint64, visit func(seq uint64, off, n int64, pt []byte)) (seq uint64, untidy, broken bool, _ error) {
	f, err := s.fs().OpenFile(s.path(seg), os.O_RDONLY, 0)
	if err != nil {
		return 0, false, false, err
	}
	defer func() { _ = f.Close() }()
	seq = seg.number
	for off := int64(headerSize); end == 0 || seq < end; seq++ {
		n, torn, broken, err := frame(f, off, seg.size)
		if err != nil {
			return 0, false, false, err
		}
		if torn || broken {
			return seq, off < seg.size, broken, nil
		}
		off += frameSize
		body := make([]byte, n)
		if err := readAt(f, body, off); err != nil {
			return 0, false, false, err
		}
		pt, err := seg.plain(seq, body)
		if err != nil {
			pt = nil
			if end == 0 {
				if torn, err = unfinished(f, off-frameSize, off+n, seg.size); err != nil {
					return 0, false, false, err
				}
				if torn {
					return seq, true, false, nil
				}
			}
		}
		if visit != nil {
			visit(seq, off, n, pt)
		}
		off += n
	}
	return seq, false, false, nil
}

// setAside moves a file that cannot be read to the directory unreadable. At
// most maxUnreadable bytes stay there, the newest, for DefaultMaxAge.
func (b *Buffer) setAside(path, name string) error {
	dir := filepath.Join(b.opts.Dir, unreadableDir)
	if err := fsutil.MkdirAll(b.fs, dir, 0o700); err != nil {
		return err
	}
	name = fmt.Sprintf("%012d-%s", b.opts.Clock.Now().Unix(), name)
	if err := b.fs.Rename(path, filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := errors.Join(b.fs.SyncDir(dir), b.fs.SyncDir(filepath.Dir(path))); err != nil {
		return err
	}
	return b.pruneUnreadable()
}

func (b *Buffer) pruneUnreadable() error {
	dir := filepath.Join(b.opts.Dir, unreadableDir)
	files, err := b.fs.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	oldest := b.opts.Clock.Now().Add(-DefaultMaxAge).Unix()
	total := int64(0)
	for _, e := range slices.Backward(files) { // the names begin with the time
		at, _, _ := strings.Cut(e.Name(), "-")
		sec, err := strconv.ParseInt(at, 10, 64)
		if err != nil {
			continue // not made by setAside
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		if total += fi.Size(); sec >= oldest && total <= maxUnreadable {
			continue
		}
		if err := b.fs.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// append writes checked observations at the end of the stream, durably. When
// it fails, nothing of the call is kept, except for what cannot be removed
// again: that is sent once more than needed.
func (s *Stream) append(obs []submit.Observation) error {
	if s.b.closed {
		return errClosed
	}
	if len(obs) == 0 {
		return nil
	}
	s.expire()
	s.dropDelivered()
	s.b.renewIdleKey()
	now := s.b.opts.Clock.Now().UTC()
	pts := make([][]byte, len(obs))
	for i, o := range obs {
		pt, err := json.Marshal(record{At: now, Obs: o})
		if err != nil {
			return err
		}
		if len(pt) > maxRecord-nonceSize-tagSize {
			return fmt.Errorf("observation too large to buffer (%d bytes)", len(pt))
		}
		pts[i] = pt
	}

	// Each run of records goes to one segment; the first may continue the
	// newest one.
	var active *segment
	size, size0 := int64(headerSize), int64(0)
	if n := len(s.segs); n > 0 && !s.untidy && s.segs[n-1].end == s.next {
		active = s.segs[n-1]
		size, size0 = active.size, active.size
	}
	var runs [][][]byte
	total, from := int64(0), 0
	if active == nil {
		total = headerSize
	}
	for i, pt := range pts {
		n := int64(recordExtra + len(pt))
		if size > headerSize && size+n > s.b.segmentBytes {
			runs = append(runs, pts[from:i])
			from, size = i, headerSize
			total += headerSize
		}
		size += n
		total += n
	}
	runs = append(runs, pts[from:])
	if *s.used()+total > s.b.maxBytes[s.kind()] {
		return fmt.Errorf("%w (%d observations, %d bytes)", ErrFull, len(s.pending), *s.used())
	}

	if !s.made {
		if err := fsutil.MkdirAll(s.fs(), s.dir(), 0o700); err != nil {
			return fmt.Errorf("buffer write: %w", err)
		}
		s.made = true
	}
	before := *s // for undo
	for i, run := range runs {
		var err error
		if i > 0 || active == nil {
			err = s.create(run, now)
		} else if len(run) > 0 {
			err = s.extend(active, run, now)
		}
		if err != nil {
			s.undo(&before, active, size0)
			return fmt.Errorf("buffer write: %w", err)
		}
	}
	return nil
}

// newHeader returns the header of a segment under the current key, and what
// encrypts its records.
func (s *Stream) newHeader(number uint64) ([]byte, sealer, error) {
	k := s.b.key
	head, err := sealHeader(k.aead, header{stream: s.name, number: number, key: k.number, epoch: s.b.epoch, owner: s.b.owner})
	return head, sealer{k.aead, sha256.Sum256(head)}, err
}

// create writes the next segment. It gets its name when it is complete.
func (s *Stream) create(run [][]byte, at time.Time) error {
	head, sealer, err := s.newHeader(s.next)
	if err != nil {
		return err
	}
	seg := &segment{number: s.next, end: s.next, key: s.b.key.number, sealer: sealer}
	b, ents, err := seg.encode(head, 0, run, at)
	if err != nil {
		return err
	}
	if err := fsutil.Replace(s.fs(), s.path(seg), b); err != nil {
		return err
	}
	s.segs = append(s.segs, seg)
	s.untidy = false
	s.added(seg, ents, int64(len(b)))
	return nil
}

// extend adds records to the newest segment.
func (s *Stream) extend(seg *segment, run [][]byte, at time.Time) error {
	b, ents, err := seg.encode(nil, seg.size, run, at)
	if err != nil {
		return err
	}
	f, err := s.fs().OpenFile(s.path(seg), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, seg.size)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	s.added(seg, ents, int64(len(b)))
	return nil
}

func (s *Stream) added(seg *segment, ents []entry, n int64) {
	seg.end += uint64(len(ents))
	seg.size += n
	s.next = seg.end
	s.pending = append(s.pending, ents...)
	*s.used() += n
}

// encode appends the records of run to b, which will be at offset base.
func (seg *segment) encode(b []byte, base int64, run [][]byte, at time.Time) ([]byte, []entry, error) {
	ents := make([]entry, 0, len(run))
	for i, pt := range run {
		seq := seg.end + uint64(i) //nolint:gosec // i >= 0
		off := base + int64(len(b)) + frameSize
		var err error
		if b, err = seg.seal(b, seq, pt); err != nil {
			return nil, nil, err
		}
		ents = append(ents, entry{seq, at, seg, off, base + int64(len(b)) - off})
	}
	return b, ents, nil
}

// undo takes a failed append back, newest file first. From here on the next
// record goes to a new segment: after a failed sync nobody knows what the end
// of the old one holds. When a file cannot be removed, it and the ones before
// it stay valid, because the records must follow each other without a gap.
func (s *Stream) undo(before *Stream, active *segment, size int64) {
	s.untidy = true
	gone := func(number uint64) bool {
		err := s.fs().Remove(s.path(&segment{number: number}))
		return err == nil || errors.Is(err, fs.ErrNotExist)
	}
	if (active == nil || s.next != active.end) && !gone(s.next) {
		return // the next segment has the same number and replaces it
	}
	for len(s.segs) > len(before.segs) {
		seg := s.segs[len(s.segs)-1]
		if !gone(seg.number) {
			return
		}
		s.segs = s.segs[:len(s.segs)-1]
		s.next = seg.number
		*s.used() -= seg.size
		s.trimPending()
	}
	if active == nil {
		return
	}
	if f, err := s.fs().OpenFile(s.path(active), os.O_RDWR, 0); err == nil {
		_ = f.Truncate(size) // only to free the space
		_ = f.Close()
	}
	*s.used() -= active.size - size
	active.size, active.end, s.next = size, before.next, before.next
	s.trimPending()
}

// trimPending forgets the entries from next on.
func (s *Stream) trimPending() {
	for len(s.pending) > 0 && s.pending[len(s.pending)-1].seq >= s.next {
		s.pending = s.pending[:len(s.pending)-1]
	}
}

// expire drops observations buffered longer than MaxAge (a prefix, as records
// are in time order). Held observations do not expire: they wait for a decision
// at the core, not for its return.
func (s *Stream) expire() {
	if s.held == nil {
		return
	}
	cut := s.b.opts.Clock.Now().Add(-s.b.opts.MaxAge)
	i := 0
	for i < len(s.pending) && s.pending[i].at.Before(cut) {
		i++
	}
	if i == 0 {
		return
	}
	if err := s.ack(s.pending[i-1].seq); err != nil {
		s.logError("could not drop expired observations", "error", err)
		return
	}
	s.expired += i
	s.b.opts.Log.Warn("buffer: dropped observations older than the buffer window", "stream", s.name, "observations", i, "max_age", s.b.opts.MaxAge.String())
}

// ack makes seq the last delivered record. The position is durable before any
// segment is deleted: a segment missing after the position is damage.
func (s *Stream) ack(seq uint64) error {
	if err := writePosition(s.fs(), s.dir(), seq); err != nil {
		return err
	}
	s.acked = seq
	i := 0
	for i < len(s.pending) && s.pending[i].seq <= seq {
		i++
	}
	s.pending = s.pending[i:]
	s.dropDelivered()
	s.b.renewIdleKey()
	return nil
}

// dropDelivered deletes the segments before the position. One that cannot be
// deleted counts against the bound and is tried again.
func (s *Stream) dropDelivered() {
	s.segs = slices.DeleteFunc(s.segs, func(seg *segment) bool {
		if seg.end > s.acked+1 {
			return false
		}
		if err := s.fs().Remove(s.path(seg)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.b.opts.Log.Warn("buffer: could not delete a delivered segment", "stream", s.name, "error", err)
			return false
		}
		*s.used() -= seg.size
		return true
	})
}

// read returns the observations of ents without the damaged ones, and the
// number of those.
func (s *Stream) read(ents []entry) (_ []submit.Observation, damaged int, _ error) {
	out := make([]submit.Observation, 0, len(ents))
	for len(ents) > 0 {
		seg := ents[0].seg
		f, err := s.fs().OpenFile(s.path(seg), os.O_RDONLY, 0)
		if err != nil {
			return nil, 0, fmt.Errorf("buffer read: %w", err)
		}
		for len(ents) > 0 && ents[0].seg == seg {
			body := make([]byte, ents[0].n)
			if err := readAt(f, body, ents[0].off); err != nil {
				_ = f.Close()
				return nil, 0, fmt.Errorf("buffer read: %w", err)
			}
			rec, err := seg.open(ents[0].seq, body)
			if err != nil {
				damaged++
			} else {
				out = append(out, rec.Obs)
			}
			ents = ents[1:]
		}
		_ = f.Close()
	}
	return out, damaged, nil
}
