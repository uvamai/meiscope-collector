package fsutil

import (
	"errors"
	"testing"
)

// TestStamp: a wrong text or checksum is damage, whatever the number says; only
// an intact stamp with another number is another version.
func TestStamp(t *testing.T) {
	const text = "MSCPTEST"
	good := Stamp(text, 3)
	if len(good) != StampSize {
		t.Fatalf("%d bytes", len(good))
	}
	if err := CheckStamp(append(Stamp(text, 3), "content"...), text, 3); err != nil {
		t.Fatal(err)
	}
	for _, other := range []uint32{0, 2, 4, 1 << 31} {
		if err := CheckStamp(Stamp(text, other), text, 3); !errors.Is(err, ErrUnsupported) {
			t.Errorf("format %d: %v", other, err)
		}
	}
	for i := range good {
		for b := range 256 {
			if byte(b) == good[i] {
				continue
			}
			bad := Stamp(text, 3)
			bad[i] = byte(b)
			if err := CheckStamp(bad, text, 3); !errors.Is(err, ErrDamaged) {
				t.Fatalf("byte %d is %d: %v", i, b, err)
			}
		}
		if err := CheckStamp(good[:i], text, 3); !errors.Is(err, ErrDamaged) {
			t.Errorf("%d bytes: %v", i, err)
		}
	}
	if err := CheckStamp(Stamp("MSCPOTHR", 4), text, 3); !errors.Is(err, ErrDamaged) {
		t.Errorf("another kind of file: %v", err)
	}
}
