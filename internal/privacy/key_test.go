package privacy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The text forms and ids in this file were computed by another program.
const (
	exampleText = KeyPrefix + "kdmfryeyl3gh6ycbrkxqzrnllb7ufqsxbkeebfnj5dgkzuhwkroguumrgy" // of SHA-256("example")
	exampleID   = "g4jftjfyn2b3strx"
	publicText  = KeyPrefix + "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp7exonle"
	zerosText   = KeyPrefix + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaamffvu2i"
	onesText    = KeyPrefix + "777777777777777777777777777777777777777777777777777uyuoiie"
)

func TestKeyForms(t *testing.T) {
	k, err := ParseKey(exampleText)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("example"))
	if !k.Valid() || !bytes.Equal(k.bytes(), want[:]) || k.Text() != exampleText || k.ID() != exampleID {
		t.Errorf("text or id differ: id %s", k.ID())
	}
	if p := publicExample(); p.Text() != publicText || p.ID() != vectors(t).KeyID {
		t.Errorf("the public example: %s, %s", p.Text(), p.ID())
	}
	if (Key{}).Valid() || (Key{}).Text() != "" || (Key{}).ID() != "" {
		t.Error("the zero Key is one")
	}
	p, err := MetadataOnly(k)
	if err != nil || p.Epoch() != "h1:"+exampleID {
		t.Errorf("epoch %s, %v", p.Epoch(), err)
	}
}

func TestNewKey(t *testing.T) {
	seen := map[string]bool{}
	first, changes := NewKey().bytes(), [keyBytes]bool{}
	for range 100 {
		k := NewKey()
		back, err := ParseKey(k.Text())
		if err != nil || !bytes.Equal(back.bytes(), k.bytes()) || back.ID() != k.ID() || len(k.ID()) != 16 {
			t.Fatalf("a new key does not come back: %v", err)
		}
		seen[k.Text()] = true
		for i, b := range k.bytes() {
			changes[i] = changes[i] || b != first[i]
		}
	}
	if slices.Contains(changes[:], false) {
		t.Errorf("some bytes are the same in every key: %v", changes)
	}
	if len(seen) != 100 {
		t.Errorf("%d different keys of 100", len(seen))
	}
}

// TestParseKeyRefuses changes one good text in every way a person or a
// program could.
func TestParseKeyRefuses(t *testing.T) {
	body := strings.TrimPrefix(exampleText, KeyPrefix)
	wrong := []string{
		"", KeyPrefix, body, "correct horse battery staple", KeyPrefix + "correct horse battery staple",
		strings.ToUpper(exampleText), KeyPrefix + strings.ToUpper(body), "MCK1:" + body, "mck2:" + body, "h1:" + body,
		exampleText + "\n", " " + exampleText, exampleText + " ", exampleText + "=", exampleText + "a", KeyPrefix + exampleText,
		KeyPrefix + body[:29] + "\n" + body[29:], KeyPrefix + body[:29] + "\r" + body[30:], KeyPrefix + body[:29] + "\n" + body[30:],
		KeyPrefix + "\u017f" + body[2:], // upper case of the long s is S
		KeyPrefix + strings.Repeat("\x00", 58), KeyPrefix + strings.Repeat("=", 58), KeyPrefix + strings.Repeat("\xff", 58),
	}
	for i := range exampleText {
		wrong = append(wrong, exampleText[:i], exampleText[:i]+exampleText[i+1:]) // cut, one missing
		for _, c := range "abcdefghijklmnopqrstuvwxyz234567018-:" {
			if s := exampleText[:i] + string(c) + exampleText[i+1:]; s != exampleText {
				wrong = append(wrong, s) // in the last place: spare bits
			}
		}
		if i > 0 && exampleText[i] != exampleText[i-1] {
			wrong = append(wrong, exampleText[:i-1]+exampleText[i:i+1]+exampleText[i-1:i]+exampleText[i+1:]) // two swapped
		}
	}
	for _, s := range wrong {
		k, err := ParseKey(s)
		if !errors.Is(err, ErrKeyForm) || k.Valid() {
			t.Errorf("%q: %v", s, err)
		}
		if len(s) > len(KeyPrefix) && err != nil && strings.Contains(err.Error(), s) {
			t.Errorf("the error quotes %q", s)
		}
	}
	for _, s := range []string{zerosText, onesText, publicText} {
		if k, err := ParseKey(s); !errors.Is(err, ErrWeakKey) || k.Valid() {
			t.Errorf("%q: %v", s, err)
		}
	}
	for v := range 256 {
		b := [keyBytes]byte(bytes.Repeat([]byte{byte(v)}, keyBytes))
		if _, err := ParseKey(holdKey(&b).Text()); !errors.Is(err, ErrWeakKey) {
			t.Errorf("32 times %d: %v", v, err)
		}
	}
	// One byte away from a weak key is a key.
	for _, i := range []int{0, 15, 31} {
		b := testKey
		b[i] ^= 0x80
		if _, err := ParseKey(holdKey(&b).Text()); err != nil {
			t.Errorf("byte %d changed: %v", i, err)
		}
	}
}

// TestKeyIsItsOwn: the array a key was made of is emptied, and the key and a
// policy do not change with it.
func TestKeyIsItsOwn(t *testing.T) {
	b := testKey
	k := holdKey(&b)
	if b != [keyBytes]byte{} {
		t.Error("the array still holds the key")
	}
	p, err := MetadataOnly(k)
	if err != nil {
		t.Fatal(err)
	}
	b[3] = 9
	if a, _ := apply(t, p, probe()); a[0].Target.Host != hashed || k.Text() != publicText {
		t.Error("the key changed from outside")
	}
}

// TestKeyIsNeverShown prints a key in every way a program could by mistake.
func TestKeyIsNeverShown(t *testing.T) {
	k := publicExample()
	type outer struct {
		K  Key
		P  *Key
		in Key
		ip *Key
		S  []Key
		M  map[string]Key
		A  any
	}
	o := outer{K: k, P: &k, in: k, ip: &k, S: []Key{k}, M: map[string]Key{"a": k}, A: k}
	var out strings.Builder
	for _, v := range []any{k, &k, o, &o, []any{k, &k}, []outer{o}, fmt.Errorf("x: %v", k)} {
		for _, verb := range "vsqxXdobcUeEfFgGtpTwz" {
			for _, flags := range []string{"", "+", "#", " ", "0", "-9.3", "# "} {
				fmt.Fprintf(&out, "%"+flags+string(verb)+"\n", v)
			}
		}
		fmt.Fprintln(&out, v)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(b)
		for _, h := range []slog.Handler{slog.NewJSONHandler(&out, nil), slog.NewTextHandler(&out, nil)} {
			slog.New(h).Info("x", "v", v, slog.Group("g", "v", v))
		}
	}
	text := out.String()
	for _, leak := range []string{
		"0 1 2 3", "00010203", "00 01 02", "0x0, 0x1", "0x00, 0x01", "0X00010203", "\x00\x01\x02", `\x00\x01\x02`, `\u0000\u0001`, "AAECAw",
		"0 1 10 11 100", strings.TrimPrefix(publicText, KeyPrefix)[:12],
	} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(leak)) {
			t.Errorf("a print shows the key as %q", leak)
		}
	}
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%#v", k), fmt.Sprintf("%x", k), k.String(), k.GoString(), k.LogValue().String()} {
		if s != "[redacted]" {
			t.Errorf("%q", s)
		}
	}
	if b, err := json.Marshal(struct{ K Key }{k}); err != nil || string(b) != `{"K":"[redacted]"}` {
		t.Errorf("%s, %v", b, err)
	}
}

// TestOnlyThisPackageHashes: the hash functions take any bytes as a key, so
// no other package of the collector may call them.
func TestOnlyThisPackageHashes(t *testing.T) {
	var users []string
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			if name, err := strconv.Unquote(i.Path.Value); err == nil && strings.HasSuffix(name, "/internal/hostmask") {
				users = append(users, filepath.ToSlash(filepath.Dir(path)))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if users = slices.Compact(users); !slices.Equal(users, []string{"../../internal/privacy"}) {
		t.Errorf("used by %q", users)
	}
}
