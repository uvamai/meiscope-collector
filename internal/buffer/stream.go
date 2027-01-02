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
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// clearEpoch is the epoch of segments with readable names.
var clearEpoch = sha256.Sum256([]byte(privacy.ClearEpoch))

// segment is one file of a stream. Only the newest one is appended to.
type segment struct {
	number uint64 // sequence number of the first record
	end    uint64 // the one after the last record
	size   int64
	key    uint32
	clear  bool // its records are readable, and the mode is another one
	other  bool // of another mode or hostname key; discard deletes it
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
	// positioned: there is a position file, under the key positionKey.
	positioned  bool
	positionKey uint32
	next        uint64 // the next record
	expired     int
	corrupt     int
	dropped     uint64 // records that wait and have no observation (record.Dropped)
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
	name        string
	segs        []*segment
	odd         []*segment // with a number no segment has
	hasPosition bool
	// clearPosition: the position is from before the mode.
	clearPosition bool
	position      *uint64 // nil: there is none, or it cannot be used
	positionKey   uint32
	temps         []string
	gone          []span // what discard has deleted
}

// span is the records from the first up to the one before end.
type span struct{ first, end uint64 }

// survey reads the beginning of every file below the buffer's directory and
// changes nothing. An error means that the buffer must not be used: a file
// that cannot be read, or one that another version, key or owner wrote.
func (b *Buffer) survey() ([]found, error) {
	top, err := b.fs.ReadDir(b.opts.Dir)
	if err != nil {
		return nil, err
	}
	var all []found
	var reserve fs.FileInfo
	var positions []fs.FileInfo
	for _, d := range top {
		if d.Name() == reserveName && d.Type().IsRegular() {
			reserve, _ = d.Info() // nil: it is written again
		}
		if d.Name() == "buffer.log" || d.Name() == "held.log" {
			return nil, unsupported(filepath.Join(b.opts.Dir, d.Name()), fsutil.ErrUnsupported)
		}
		if strings.HasPrefix(d.Name(), "."+reserveName+"-") {
			b.reserveTemps = append(b.reserveTemps, filepath.Join(b.opts.Dir, d.Name()))
			continue
		}
		isStream := validStream(strings.TrimSuffix(d.Name(), heldSuffix))
		if (isStream || d.Name() == unreadableDir) && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return nil, fmt.Errorf("%s is a link. Nothing was changed; put a directory in its place, and to keep the buffer elsewhere use another buffer directory", filepath.Join(b.opts.Dir, d.Name()))
		}
		if !d.IsDir() || !isStream {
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
			if (isSegment || e.Name() == positionName) && !e.Type().IsRegular() {
				return nil, fmt.Errorf("%s is not a regular file. Nothing was changed; move it away", path)
			}
			switch {
			case isSegment && number > maxNumber:
				f.odd = append(f.odd, &segment{number: number, err: errors.New("impossible number")})
			case isSegment:
				raw, size, err := b.readStart(path, headerSize)
				if err != nil {
					return nil, err
				}
				seg := &segment{number: number, size: size, sealer: sealer{head: sha256.Sum256(raw)}}
				var h header
				h, seg.err = openHeader(b.keys, segmentText, raw)
				if (seg.err == nil || errors.Is(seg.err, errWrongKey)) && (h.key != 0) != b.opts.OwnKeys {
					return nil, fmt.Errorf("%s: written with the other kind of key (one from the credentials, or one of the buffer itself). Nothing was changed; use another directory", path)
				}
				seg.key, seg.aead = h.key, b.keys[h.key].aead
				if size > maxFile && (seg.err == nil || errors.Is(seg.err, errWrongKey)) {
					seg.err = fmt.Errorf("%w: impossible size", fsutil.ErrDamaged)
				}
				switch {
				case errors.Is(seg.err, fsutil.ErrUnsupported):
					return nil, unsupported(path, seg.err)
				case errors.Is(seg.err, errWrongKey) && !b.opts.OwnKeys:
					// The file is intact, and its key is kept elsewhere, so it is
					// not lost. For the buffer's own keys see settleKeys.
					return nil, fmt.Errorf("%s: %w (wrong buffer key?). Nothing was changed; use the key it was written with, or move the file away: then its observations are not sent", path, errWrongKey)
				case seg.err == nil:
					if h.owner != b.owner {
						return nil, fmt.Errorf("%s: %w", path, ErrOtherOwner)
					}
					switch {
					case h.epoch == b.epoch:
					case (!b.hashing || h.epoch != clearEpoch) && b.opts.BeforeDiscard != nil:
						seg.other = true
					case !b.hashing || h.epoch != clearEpoch:
						return nil, fmt.Errorf("%s: %w", path, ErrOtherMode)
					case !b.opts.OwnKeys:
						return nil, fmt.Errorf("%s: %w", path, ErrClearWaits)
					default:
						seg.clear = true
					}
					if h.stream != f.name || h.number != number {
						seg.err = errors.New("belongs to another place")
					}
				}
				if seg.err != nil && number > maxLoaded {
					// A name that no header proves does not move the stream to the limit.
					seg.err = fmt.Errorf("impossible number: %w", seg.err)
					f.odd = append(f.odd, seg)
					continue
				}
				f.segs = append(f.segs, seg)
			case e.Name() == positionName:
				raw, _, err := b.readStart(path, headerSize)
				if err != nil {
					return nil, err
				}
				h, err := openHeader(b.keys, positionText, raw)
				if errors.Is(err, fsutil.ErrUnsupported) {
					return nil, unsupported(path, err)
				}
				f.hasPosition = true
				if fi, err := e.Info(); err == nil {
					positions = append(positions, fi)
				}
				if err == nil && h.stream == f.name && h.owner == b.owner && h.number <= maxNumber {
					f.position, f.positionKey = &h.number, h.key
					f.clearPosition = b.hashing && h.epoch == clearEpoch
				}
			case strings.HasPrefix(e.Name(), "."+positionName+"-") || strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), segmentSuffix+"-"):
				f.temps = append(f.temps, path)
			}
		}
		if len(f.segs)+len(f.odd)+len(f.temps) > 0 || f.hasPosition {
			slices.SortFunc(f.segs, func(a, b *segment) int { return cmp.Compare(a.number, b.number) })
			all = append(all, f)
		}
	}
	b.lookForReserve(reserve, positions)
	return all, nil
}

// discard deletes the segments of another mode or hostname key in all, with every
// stream and held part. When it fails or is interrupted, the next Open goes on.
// The position stays: what comes next is numbered on from there.
func (b *Buffer) discard(all []found) error {
	isOther := func(seg *segment) bool { return seg.other }
	waited := map[string]int{}
	toDrop := false
	for _, f := range all {
		for _, seg := range f.segs {
			if !seg.other {
				continue
			}
			toDrop = true
			if seg.err != nil {
				continue // in the wrong place: nobody can say what it holds
			}
			s := &Stream{b: b, name: f.name}
			if _, _, _, err := s.walk(seg, 0, func(seq uint64, _, _ int64, pt []byte) {
				var rec record
				if (f.position == nil || seq > *f.position) && pt != nil && json.Unmarshal(pt, &rec) == nil && !rec.Dropped {
					waited[f.name]++
				}
			}); err != nil {
				return err
			}
		}
	}
	if !toDrop {
		return nil
	}
	if err := b.opts.BeforeDiscard(); err != nil {
		return err
	}
	for i := range all {
		f := &all[i]
		if !slices.ContainsFunc(f.segs, isOther) {
			continue
		}
		dir := filepath.Join(b.opts.Dir, f.name)
		for j, seg := range f.segs {
			if !seg.other {
				continue
			}
			if j+1 < len(f.segs) { // behind the last one nothing can be missing
				f.gone = append(f.gone, span{seg.number, f.segs[j+1].number})
			}
			if err := b.fs.Remove(filepath.Join(dir, segmentName(seg.number))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		// Before anything new gets the name of a deleted one.
		if err := b.fs.SyncDir(dir); err != nil {
			return err
		}
		f.segs = slices.DeleteFunc(f.segs, isOther)
		b.opts.Log.Warn("buffer: "+DiscardedMessage, "stream", f.name, "observations", waited[f.name])
	}
	return nil
}

// DiscardedMessage is logged for each stream with the number of observations that
// were waiting in it. After a crash in between it can be too low.
const DiscardedMessage = "observations that waited were dropped, because they were collected in another privacy mode or with another hostname key; their sources are read again"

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
	raw, st, err := startOf(f, n)
	if err != nil {
		return nil, 0, err
	}
	return raw, st.Size(), nil
}

func startOf(f fsutil.File, n int64) ([]byte, fs.FileInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	raw := make([]byte, min(n, st.Size()))
	return raw, st, readAt(f, raw, 0)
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
	acked := first - 1
	switch {
	case f.position != nil:
		acked = *f.position
		s.positioned, s.positionKey = true, f.positionKey
	case len(f.segs) > 0 && (f.hasPosition || first > 1):
		s.logError("the position is missing or damaged; observations that were delivered may be sent again")
	case f.hasPosition: // nothing it could be needed for
		if err := s.fs().Remove(filepath.Join(s.dir(), positionName)); err != nil {
			return err
		}
	}
	s.acked, s.next = acked, acked+1
	unknown := uint64(0) // damage at the end, where the number of records is not known
	keyLost := false     // a segment could not be opened, and so not the position either
	for _, seg := range f.odd {
		if err := s.b.setAside(s.path(seg), s.name+"-"+segmentName(seg.number)); err != nil {
			return err
		}
		s.logError(s.b.asideText()+" a segment that cannot be read", "number", seg.number, "error", seg.err)
		unknown++
	}
	for i, seg := range f.segs {
		newest := i == len(f.segs)-1
		end := uint64(0)
		if !newest {
			end = f.segs[i+1].number
		}
		if !newest && end <= acked+1 {
			seg.err, seg.end = nil, end // delivered, whatever it holds
		}
		if seg.err == nil && seg.end == 0 {
			broken, err := s.scan(seg, end)
			if err != nil {
				return err
			}
			switch {
			case seg.end == seg.number:
				// It got its name with a record in it. The next segment has the
				// same number, so this one must not stay.
				seg.err = errors.New("no record can be read")
			case newest && broken:
				unknown++
			}
		}
		if seg.err != nil {
			if newest {
				s.untidy = true // the one before may end with damage
				broken := true
				if errors.Is(seg.err, errWrongKey) { // the records can be counted without it
					var err error
					if end, _, broken, err = s.walk(seg, 0, nil); err != nil {
						return err
					}
				}
				if broken || end == seg.number {
					unknown++
				}
			}
			if err := s.b.setAside(s.path(seg), s.name+"-"+segmentName(seg.number)); err != nil {
				return err
			}
			s.logError(s.b.asideText()+" a segment that cannot be read", "number", seg.number, "error", seg.err)
			keyLost = keyLost || errors.Is(seg.err, errWrongKey)
			s.next = max(s.next, seg.number, end)
			continue
		}
		s.segs = append(s.segs, seg)
		*s.used() += seg.size
		s.next = max(s.next, seg.end)
	}
	for _, g := range f.gone { // dropped and told already, not damaged
		if first, end := max(g.first, acked+1), min(g.end, s.next); first < end {
			s.dropped += end - first
		}
	}
	if lost := s.next - acked - 1 - uint64(len(s.pending)) - s.dropped + unknown; lost > 0 {
		s.corrupt = int(lost) //nolint:gosec // a number of records
		text := "records are damaged or missing; their observations are lost"
		if keyLost && !s.positioned {
			// Without the key nothing says how far the first segment was delivered.
			text = "the key of these records is lost, and their observations with it; at most this many, because some may have been delivered before"
		}
		s.logError(text, "records", lost)
	}
	if s.passLoss(acked) > acked {
		return s.ack(acked)
	}
	s.dropDelivered()
	return nil
}

// scan finds the records of seg that wait for the core.
func (s *Stream) scan(seg *segment, end uint64) (broken bool, err error) {
	next, rest, broken, err := s.walk(seg, end, func(seq uint64, off, n int64, pt []byte) {
		var rec record
		switch {
		case seq <= s.acked || pt == nil || json.Unmarshal(pt, &rec) != nil:
		case rec.Dropped:
			s.dropped++
		default:
			s.pending = append(s.pending, entry{seq, rec.At, seg, off, n})
		}
	})
	if err != nil {
		return false, err
	}
	s.untidy = rest > 0 && end == 0
	seg.end = max(next, end)
	if s.untidy && !broken {
		s.b.opts.Log.Warn("buffer: the last write to a segment is not complete; if it was confirmed, its observations are lost",
			"stream", s.name, "file", segmentName(seg.number), "bytes", rest)
	}
	return broken, nil
}

// walk calls visit, unless it is nil, for the records of seg up to the sequence
// number end, or to the end of the file when end is 0. The plain text is nil for
// a record that does not authenticate or has no content (rewriteSegment); it is
// passed by its length, so it does not cost the ones after it. walk returns the
// number after the last record, and how many bytes follow that are no record:
// the rest of an unfinished write, or damage (broken).
func (s *Stream) walk(seg *segment, end uint64, visit func(seq uint64, off, n int64, pt []byte)) (seq uint64, rest int64, broken bool, _ error) {
	f, err := s.fs().OpenFile(s.path(seg), os.O_RDONLY, 0)
	if err != nil {
		return 0, 0, false, err
	}
	defer func() { _ = f.Close() }()
	seq = seg.number
	for off := int64(headerSize); end == 0 || seq < end; seq++ {
		n, torn, broken, err := frame(f, off, seg.size)
		if err != nil {
			return 0, 0, false, err
		}
		if torn || broken {
			return seq, seg.size - off, broken, nil
		}
		off += frameSize
		body := make([]byte, n)
		if err := readAt(f, body, off); err != nil {
			return 0, 0, false, err
		}
		pt, err := seg.plain(seq, body)
		if err != nil {
			pt = nil
			if end == 0 {
				if torn, err = unfinished(f, off-frameSize, off+n, seg.size); err != nil {
					return 0, 0, false, err
				}
				if torn {
					return seq, seg.size - off + frameSize, false, nil
				}
			}
		}
		if visit != nil {
			visit(seq, off, n, pt)
		}
		off += n
	}
	return seq, 0, false, nil
}

// asideText says in the log what setAside did.
func (b *Buffer) asideText() string {
	if b.hashing {
		return "deleted"
	}
	return "set aside"
}

// setAside moves a file that cannot be read to the directory unreadable. At
// most maxUnreadable bytes stay there, the newest, for DefaultMaxAge. In
// metadata-only mode the file is deleted: nobody can say then whether it is from
// before the mode.
func (b *Buffer) setAside(path, name string) error {
	if b.hashing {
		if err := b.fs.Remove(path); err != nil {
			return err
		}
		return b.fs.SyncDir(filepath.Dir(path))
	}
	dir := filepath.Join(b.opts.Dir, unreadableDir)
	if err := fsutil.MkdirAll(b.fs, dir, 0o700); err != nil {
		return err
	}
	name, err := freeName(b.fs, dir, fmt.Sprintf("%012d-%s", b.opts.Clock.Now().Unix(), name))
	if err != nil {
		return err
	}
	if err := b.fs.Rename(path, filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := errors.Join(b.fs.SyncDir(dir), b.fs.SyncDir(filepath.Dir(path))); err != nil {
		return err
	}
	return b.pruneUnreadable()
}

// freeName returns name, or name with a counter after it, so that no file in
// dir has it: two files set aside in one second under one name are both kept.
// It looks in the listing and opens nothing.
func freeName(fsys fsutil.FS, dir, name string) (string, error) {
	files, err := fsys.ReadDir(dir)
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(files))
	for _, e := range files {
		taken[e.Name()] = true
	}
	free := name
	for n := 1; taken[free]; n++ {
		free = fmt.Sprintf("%s.%d", name, n)
	}
	return free, nil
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
	total, gone := int64(0), false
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
		if total += fi.Size(); !b.hashing && sec >= oldest && total <= maxUnreadable {
			continue
		}
		if err := b.fs.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
		gone = true
	}
	if b.hashing && gone {
		return b.fs.SyncDir(dir) // a power loss must not bring it back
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
		if len(pt) > maxPlain {
			return fmt.Errorf("observation too large to buffer (%d bytes)", len(pt))
		}
		pts[i] = pt
	}

	// Each run of records goes to one segment; the first may continue the
	// newest one.
	var active *segment
	size, size0 := int64(headerSize), int64(0)
	if n := len(s.segs); n > 0 && !s.untidy && s.segs[n-1].end == s.next && s.segs[n-1].key == s.b.key.number {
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
	if !s.positioned {
		// From here on each position replaces another one, so on a full disk the
		// reserve is never used up.
		b, err := s.sealPosition(s.acked)
		if err == nil {
			err = fsutil.Replace(s.fs(), filepath.Join(s.dir(), positionName), b)
		}
		if err != nil {
			return fmt.Errorf("buffer write: %w", err)
		}
		s.positioned, s.positionKey = true, s.b.key.number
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
	head, err := sealHeader(k.aead, segmentText, header{stream: s.name, number: number, key: k.number, epoch: s.b.epoch, owner: s.b.owner})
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
// of the old one holds. The file with the next number is there when only the
// sync after its rename failed; left behind, it would hide records that later
// calls write with numbers from its own on. When a file cannot be removed, it
// and the ones before it stay valid, because the records must follow each other
// without a gap. For the same reason each deletion is durable before the next
// one: after a power loss a later file must not be back without an earlier one.
func (s *Stream) undo(before *Stream, active *segment, size int64) {
	s.untidy = true
	gone := func(number uint64) bool {
		err := s.fs().Remove(s.path(&segment{number: number}))
		if err == nil {
			_ = s.fs().SyncDir(s.dir()) // a failure matters only with a power loss
		}
		return err == nil || errors.Is(err, fs.ErrNotExist)
	}
	if !gone(s.next) {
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

// passLoss returns the last record before the first one after seq that can
// still be delivered. Passing what is lost makes it count at one start only,
// and its bytes are free again.
func (s *Stream) passLoss(seq uint64) uint64 {
	for _, e := range s.pending {
		if e.seq > seq {
			return e.seq - 1
		}
	}
	return s.next - 1
}

// ack makes seq the last delivered record. The position is durable before any
// segment is deleted: a segment missing after the position is damage.
func (s *Stream) ack(seq uint64) error {
	seq = s.passLoss(seq)
	b, err := s.sealPosition(seq)
	if err != nil {
		return err
	}
	if err := s.b.writePosition(filepath.Join(s.dir(), positionName), b); err != nil {
		return err
	}
	s.acked, s.positioned, s.positionKey = seq, true, s.b.key.number
	i := 0
	for i < len(s.pending) && s.pending[i].seq <= seq {
		i++
	}
	s.pending = s.pending[i:]
	s.dropDelivered()
	s.b.ensureReserve()
	s.b.dropIdleKeys()
	s.b.renewIdleKey()
	return nil
}

func (s *Stream) sealPosition(seq uint64) ([]byte, error) {
	k := s.b.key
	return sealHeader(k.aead, positionText, header{stream: s.name, number: seq, key: k.number, epoch: s.b.epoch, owner: s.b.owner})
}

// dropDelivered deletes the segments before the position. One that cannot be
// deleted ends it, because each may wait for others to close the file. What is
// left counts against the bound and is tried again.
func (s *Stream) dropDelivered() {
	failed := false
	s.segs = slices.DeleteFunc(s.segs, func(seg *segment) bool {
		if failed || seg.end > s.acked+1 {
			return false
		}
		if err := s.fs().Remove(s.path(seg)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.b.opts.Log.Warn("buffer: could not delete a delivered segment", "stream", s.name, "error", err)
			failed = true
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
