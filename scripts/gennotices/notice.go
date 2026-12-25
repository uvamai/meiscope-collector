package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The two lists below are reviewed by hand. Everything else that looks like a
// notice is copied, or stops the program.

// notNotices are lines with a lone (c) or © that name nobody, with their file.
var notNotices = map[string]bool{
	"encoding/xml/xml.go: ©": true, // table of HTML names
	"runtime/arena.go: (c) Failing all the above, memory for a new chunk is mapped.":      true,
	"runtime/arena.go: (c) Any remaining partially-used chunk is placed on a reuse list.": true,
	"runtime/mbitmap.go: in the word is equal to the number we need (c),":                 true,
	"unicode/tables.go: '©'": true,
}

// binaryFiles are linked files that are not text and hold no notice.
var binaryFiles = map[string]bool{
	"google.golang.org/protobuf/internal/editiondefaults/editions_defaults.binpb": true, // default values
}

// foreignNotices returns the notices in the files that the licence files of
// their module (known) do not contain, sorted by file, the same text once. In
// own files, which may speak about licences and number points as (c), only a
// clear copyright notice or the text of a licence counts.
func foreignNotices(files map[string]string, known string, own bool) ([]textFile, error) {
	have := newCoverage(known, own)
	printed := map[string]bool{}
	var found []textFile
	for _, f := range sorted(files) { // f.text is the local name
		text, err := readText(f.text)
		if errors.Is(err, errBinary) && binaryFiles[f.name] {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		parts, err := split(f.name, text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		var foreign []string
		for _, p := range parts {
			covered, err := have.covers(f.name, p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.name, err)
			}
			if key := words(p.text); !covered && !printed[key] {
				printed[key] = true
				foreign = append(foreign, strings.TrimRight(p.text, "\n"))
			}
		}
		if len(foreign) > 0 {
			found = append(found, textFile{f.name, strings.Join(foreign, "\n\n")})
		}
	}
	return found, nil
}

var (
	errBinary    = errors.New("not a text file: look for notices in it by hand, then add it to binaryFiles")
	binaryNotice = regexp.MustCompile(`(?i)c\x00?o\x00?p\x00?y\x00?r\x00?i\x00?g\x00?h\x00?t|©`)
)

// readText reads a UTF-8 or Latin-1 file, with line ends as \n.
func readText(name string) (string, error) {
	b, err := os.ReadFile(name) //nolint:gosec // a file that the go command listed
	if err != nil {
		return "", err
	}
	if bytes.ContainsFunc(b, func(r rune) bool { return r < ' ' && !strings.ContainsRune("\t\n\v\f\r", r) }) {
		if binaryNotice.Match(b) {
			return "", errors.New("not a text file, but it holds a copyright notice")
		}
		return "", errBinary
	}
	text := string(b)
	if !utf8.Valid(b) {
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		text = string(r)
	}
	return strings.NewReplacer("\ufeff", "", "\r\n", "\n", "\r", "\n").Replace(text), nil
}

// part is a piece of a file that is judged and copied as a whole.
type part struct {
	text string // as in the file
	read string // the text to search: a string without its escapes
	code bool   // a string in Go code: only a clear notice counts
}

// split returns the parts of a file that can hold a notice. In source code
// these are the runs of comments with no code between them, so the whole
// leading comment is one part, with the empty lines in it. Every other file is
// one part.
func split(name, text string) ([]part, error) {
	switch strings.ToLower(path.Ext(name)) {
	case ".go":
		return splitGo(text)
	case ".s", ".h", ".c", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".m", ".js", ".mjs", ".ts", ".css":
		parts, code := splitC(text)
		for _, l := range strings.Split(code, "\n") {
			if len(marks(l, true)) > 0 { // a notice outside the comments
				return []part{{text: text, read: text}}, nil
			}
		}
		return parts, nil
	}
	return []part{{text: text, read: text}}, nil
}

// comments collects the runs of comments of a file.
type comments struct {
	src        string
	parts      []part
	start, end int
	last       int // start of the last comment that follows an empty line
	open       bool
}

func (c *comments) add(from, to int) {
	if !c.open {
		c.start, c.last, c.open = from, from, true
	} else if strings.Count(c.src[c.end:from], "\n") > 1 {
		c.last = from
	}
	c.end = to
}

// flush ends the run: code follows.
func (c *comments) flush() {
	if c.open {
		t := c.src[c.start:c.end]
		c.parts = append(c.parts, part{text: t, read: t})
	}
	c.open = false
}

// packageDoc is how the documentation of a package starts.
var packageDoc = regexp.MustCompile(`^(?://|/\*)\s*(?:Package|Command) \S`)

// endHeader ends the leading comment of a Go file. The documentation of the
// package is a part of its own, so that it is not copied with the header.
func (c *comments) endHeader() {
	if c.open && c.last > c.start && packageDoc.MatchString(c.src[c.last:c.end]) {
		doc, end := c.last, c.end
		c.end = doc
		c.flush()
		c.add(doc, end)
	}
	c.flush()
}

func splitGo(text string) ([]part, error) {
	var (
		s     scanner.Scanner
		first error
	)
	c := comments{src: text}
	file := token.NewFileSet().AddFile("", -1, len(text))
	s.Init(file, []byte(text), func(_ token.Position, msg string) {
		if first == nil {
			first = errors.New(msg)
		}
	}, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		switch {
		case tok == token.COMMENT:
			at := file.Offset(pos)
			c.add(at, at+len(lit))
		case tok == token.SEMICOLON && lit == "\n": // a line end, not code
		case tok == token.PACKAGE:
			c.endHeader()
		default:
			c.flush()
			if tok == token.STRING && first == nil {
				v, err := strconv.Unquote(lit)
				if err != nil {
					return nil, err
				}
				c.parts = append(c.parts, part{text: lit, read: v, code: true})
			}
		}
		if tok == token.EOF {
			return c.parts, first
		}
	}
}

// splitC does the same for assembly, C and scripts, and returns the code
// between the comments too. It does not know strings: a comment mark in one
// only makes a part longer.
func splitC(text string) (parts []part, code string) {
	var rest strings.Builder
	c := comments{src: text}
	for i := 0; i < len(text); {
		size := 0
		switch {
		case strings.HasPrefix(text[i:], "//"):
			size = strings.Index(text[i:]+"\n", "\n")
		case strings.HasPrefix(text[i:], "/*"):
			if size = strings.Index(text[i+2:], "*/") + 4; size == 3 { // no end
				size = len(text) - i
			}
		default:
			if !strings.ContainsRune(" \t\n\v\f", rune(text[i])) {
				c.flush()
			}
			rest.WriteByte(text[i])
			i++
			continue
		}
		c.add(i, i+size)
		i += size
	}
	c.flush()
	return c.parts, rest.String()
}

var (
	markRE     = regexp.MustCompile(`(?i)spdx-(?:file|snippet)copyrighttext|copyright(?:ed|s)?|\bcopr\.|©|&copy;|&#(?:169|xa9);|\(\s*c\s*\)`)
	yearRE     = regexp.MustCompile(`\b(?:19|20)\d\d\b`)
	yearAfter  = regexp.MustCompile(`^[\s,:.\-–]*(?:19|20)\d\d`)
	yearBefore = regexp.MustCompile(`(?:19|20)\d\d[\s,.]*$`)
	callBefore = regexp.MustCompile(`[\pL\pN_)\]}(]$`)
	fillRE     = regexp.MustCompile(`(?i)\b(?:19|20)\d\d\b|\bpresent\b|all\s+rights\s+reserved`)
	decoration = regexp.MustCompile(`^(?:[\s/*#;!|]|<!--|-- )+|(?:[\s*/|]|-->)+$`)
	// proseRE is what follows the word copyright in the text of a licence.
	proseRE = regexp.MustCompile(`(?i)^[\s"'”)*]*(?:notices?|holders?|owners?|laws?|licen[sc]es?|statements?|interests?|disclaimers?|and (?:related|neighbou?ring|licen[sc]e|permission))\b\s*(.?)`)
	// introRE are words in front of a notice that name nobody.
	introRE = regexp.MustCompile(`\b(?:portions|parts|some|revisions|modifications|changes|additions|additional|original|originally|and|also|this|file|code|software|is|are|of|the|by)\b`)
)

// marks returns the places in a line where a notice starts. A lone (c) counts
// with a year beside it and, unless strict, also without one when it is not a
// function call.
func marks(line string, strict bool) [][]int {
	var list [][]int
	for _, m := range markRE.FindAllStringIndex(line, -1) {
		if n := len(list); n > 0 && holder(line[list[n-1][1]:m[0]]) == "" { // "Copyright (c)": one mark
			list[n-1][1] = m[1]
			continue
		}
		if line[m[0]] == '(' && !yearAfter.MatchString(line[m[1]:]) && !yearBefore.MatchString(line[:m[0]]) &&
			(strict || callBefore.MatchString(line[:m[0]])) {
			continue
		}
		list = append(list, m)
	}
	return list
}

// words is a text in lower case without marks and line ends.
func words(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), " ")
}

// holder is the text of a notice as words, without years.
func holder(s string) string {
	h := words(fillRE.ReplaceAllString(s, " "))
	return strings.TrimPrefix(strings.TrimPrefix(h, "by "), "the ")
}

// analysis is what a text says about copyright.
type analysis struct {
	holders    []string // one for each notice
	paragraphs []string // the other text, as words
	unread     string   // a line with a notice that names nobody
}

// analyse reads the notices of a text in the named file; strict is for strings and own files.
func analyse(name, text string, strict bool) analysis {
	var (
		a    analysis
		para strings.Builder
	)
	endPara := func() {
		if p := words(para.String()); p != "" {
			a.paragraphs = append(a.paragraphs, p)
		}
		para.Reset()
	}
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = decoration.ReplaceAllString(lines[i], "")
	}
	for i, line := range lines {
		var places [][]int
		if !notNotices[name+": "+line] {
			places = marks(line, strict)
		}
		if len(places) == 0 && words(line) == "" {
			endPara()
			continue
		}
		next := "" // the next line with text, for a notice at the end of this one
		for _, l := range lines[i+1:] {
			if words(l) != "" {
				next = l
				break
			}
		}
		notice, before := false, 0
		for j, m := range places {
			end := len(line)
			if j+1 < len(places) {
				end = places[j+1][0]
			}
			intro, after := line[before:m[0]], line[m[1]:end]
			before = end
			if isProse(line[m[0]:m[1]], after, next) {
				continue
			}
			notice = true
			h := holder(after)
			if h == "" {
				h = holder(next)
			}
			h = strings.TrimSpace(words(introRE.ReplaceAllString(words(intro), " ")) + " " + h)
			if h == "" {
				a.unread = line
			}
			a.holders = append(a.holders, h)
		}
		if !notice {
			para.WriteString(line + "\n")
		}
	}
	endPara()
	return a
}

// isProse tells "the copyright notice" and "copyright holders" in the text of
// a licence from a notice. Only the word is used so, not a sign.
func isProse(mark, after, next string) bool {
	if !strings.HasPrefix(strings.ToLower(mark), "copyright") || strings.ContainsAny(mark, "©&(") || yearRE.MatchString(after) {
		return false
	}
	if words(after) == "" {
		after = next
	}
	m := proseRE.FindStringSubmatch(after)
	return m != nil && m[1] != ":" && m[1] != "="
}

// coverage is what the licence files of a module contain.
type coverage struct {
	holders map[string]bool
	text    string // as words, with a space at both ends
	own     bool   // for files of the main module
}

func newCoverage(known string, own bool) coverage {
	c := coverage{holders: map[string]bool{}, text: " " + words(known) + " ", own: own}
	for _, h := range analyse("", known, false).holders {
		c.holders[h] = true
	}
	return c
}

// These match text that gives or refuses rights, as words.
const permission = `licen[sc]ed (?:under|by|to)|(?:under|governed by) (?:[\pL\pN]+ ){0,7}licen[sc]e|following (?:licen[sc]e|notice)|` +
	`permission (?:is (?:hereby )?(?:granted|given)|to use)|permitted provided|redistributions?|public domain|spdx licen[sc]e identifier|freely granted|used freely|free of charge|` +
	`without (?:any )?warranty|warranties|creative commons|cc0 1 0|cc by|gnu (?:lesser |library |affero )?general public|[al]?gpl(?:v?[23])?|` +
	`(?:mit|bsd|isc|zlib|apache|boost software|mozilla public|eclipse public) licen[sc]e|unlicen[sc]e`

var (
	alone = regexp.MustCompile(`\b(?:` + permission + `)\b`)
	// besideNotice is the wider list for a text that also has a copyright notice.
	besideNotice = regexp.MustCompile(`\b(?:` + permission + `|licen[sc]\pL*|permission (?:is (?:hereby )?(?:granted|given)|to|of)|(?:is|are|use) permitted (?:provided|to|for|only|if)|redistribut\pL*|warrant\pL*|liab\pL*|freely|this notice|as is|` +
		`without restriction|free (?:to|for)|terms and conditions|(?:following|these|their|terms of the|terms of this) (?:terms|licen[sc]e)|terms of use|may (?:not )?(?:be )?(?:used|use|copy|copied|modify|distribute|distributed))\b`)
	fullText = regexp.MustCompile(`permission is hereby granted|redistribution and use in source`)
)

// references are texts that only point at the module's own licence file. Each
// counts when that file holds the licence it names. \s is also the end of a
// paragraph.
var references = []struct{ text, needs *regexp.Regexp }{
	{phrase(`use of this source code is governed by an? bsd style licen[sc]e that can be found (?:in|src) the licen[sc]e file`), bsdText},
	{phrase(`use of this source code is governed by an? mit style licen[sc]e that can be found in the licen[sc]e file`), mitLicence},
	{phrase(`licensed under the apache license version 2 0 the license you may not use this file except in compliance with the license ` +
		`you may obtain a copy of the license at https? www apache org licenses license 2 0`), apacheText},
	{phrase(`unless required by applicable law or agreed to in writing software distributed under the license is distributed on an as is basis ` +
		`without warranties or conditions of any kind either express or implied see the license for the specific language governing ` +
		`permissions and limitations under the license`), apacheText},
	{phrase(`spdx license identifier apache 2 0`), apacheText},
	{phrase(`spdx license identifier mit`), mitLicence},
}

var (
	bsdText    = phrase(`redistribution and use in source and binary forms`)
	mitLicence = phrase(`permission is hereby granted free of charge`)
	apacheText = phrase(`apache license version 2 0`)
)

func phrase(s string) *regexp.Regexp {
	return regexp.MustCompile(`\b` + strings.ReplaceAll(s, " ", `\s`) + `\b`)
}

// covers reports whether the licence files contain everything that a part says
// about copyright and licence.
func (c coverage) covers(name string, p part) (bool, error) {
	a := analyse(name, p.read, p.code || c.own)
	if a.unread != "" {
		return false, fmt.Errorf("no holder in the copyright notice %q", a.unread)
	}
	for _, h := range a.holders {
		if !c.holders[h] {
			return false, nil
		}
	}
	rights := alone
	switch {
	case len(a.holders) > 0 && !p.code:
		rights = besideNotice
	case p.code || c.own:
		rights = fullText
	}
	rest := strings.Join(a.paragraphs, "\n")
	if !rights.MatchString(rest) {
		return true, nil
	}
	for _, r := range references {
		if r.needs.MatchString(c.text) {
			rest = r.text.ReplaceAllString(rest, " ")
		}
	}
	for _, para := range strings.Split(rest, "\n") {
		para = strings.TrimSpace(para)
		if rights.MatchString(para) && !strings.Contains(c.text, " "+para+" ") {
			return false, nil
		}
	}
	return true, nil
}
