package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	knownLicence = "Lib Licence\n\nCopyright (c) 2020 The Lib Authors. All rights reserved.\n\nPermission is hereby granted to everybody.\n"
	mitText      = "Permission is hereby granted, free of charge, to any person obtaining a copy"
	goHeader     = "// Copyright 2020 The Lib Authors. All rights reserved.\n"
	mplText      = "Mozilla Public License Version 2.0\n"
)

// app writes a throwaway main module that links the module example.com/lib,
// both in a new directory. Files are below lib/ unless they start with "/".
// Nothing is fetched: the library is a directory replacement.
func app(t *testing.T, files map[string]string) string {
	t.Helper()
	for k, v := range map[string]string{"GOPROXY": "off", "GOFLAGS": "-mod=mod", "GOWORK": "off", "GOTOOLCHAIN": "local"} {
		t.Setenv(k, v)
	}
	all := map[string]string{
		"/go.mod":          "module example.com/app\n\ngo 1.21\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => ./lib\n",
		"/cmd/app/main.go": "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.F() }\n",
		"go.mod":           "module example.com/lib\n\ngo 1.21\n",
		"lib.go":           "package lib\n\nfunc F() {}\n",
		"LICENSE":          knownLicence,
	}
	for name, text := range files {
		all[name] = text
	}
	dir := t.TempDir()
	for name, text := range all {
		if text == "" {
			continue // the case leaves this default file out
		}
		p := filepath.Join(dir, "lib", name)
		if rest, ok := strings.CutPrefix(name, "/"); ok {
			p = filepath.Join(dir, rest)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// generate runs the program in dir and returns the file it wrote ("" when it
// wrote none).
func generate(t *testing.T, dir, targets string, mains ...string) (string, error) {
	t.Helper()
	if len(mains) == 0 {
		mains = []string{"./cmd/app"}
	}
	out := filepath.Join(t.TempDir(), "out")
	var log bytes.Buffer
	err := run(dir, append([]string{"-o", out, "-targets", targets}, mains...), &log)
	b, rerr := os.ReadFile(out) //nolint:gosec // a file in the test's own directory
	if rerr != nil && !os.IsNotExist(rerr) {
		t.Fatal(rerr)
	}
	if err == nil && !strings.Contains(log.String(), "gen-notices: wrote") {
		t.Errorf("no message about the written file: %q", log.String())
	}
	return string(b), err
}

// stdFiles are the library files that the last run read.
var stdFiles map[string]string

// TestMain keeps the notices of the standard library for all tests with the
// same linked files. Without this, the race detector makes them take minutes.
func TestMain(m *testing.M) {
	kept := map[string][]textFile{}
	stdNotices = func(files map[string]string, known string, own bool) ([]textFile, error) {
		stdFiles = files
		var key strings.Builder
		for _, f := range sorted(files) {
			key.WriteString(f.name + "=" + f.text + "\n")
		}
		if found, ok := kept[key.String()]; ok {
			return found, nil
		}
		found, err := foreignNotices(files, known, own)
		if err == nil {
			kept[key.String()] = found
		}
		return found, err
	}
	os.Exit(m.Run())
}

// libSection is the part of the output about example.com/lib.
func libSection(t *testing.T, out string) string {
	t.Helper()
	_, s, ok := strings.Cut(out, separator+"\nexample.com/lib v0.0.0")
	if !ok {
		t.Fatalf("no section for example.com/lib in:\n%s", out)
	}
	return s
}

func TestModuleSections(t *testing.T) {
	dir := app(t, map[string]string{
		"LICENSE":     "",
		"LICENSE.txt": "MIT License, permission is hereby granted\r\nsecond line\r\n",
		"NOTICE":      "This product includes lib by Example\n",
		"PATENTS":     "Additional IP Rights Grant\n",
	})
	out, err := generate(t, dir, "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"MIT License, permission is hereby granted\nsecond line\n",
		"--- NOTICE ---", "This product includes lib by Example",
		"--- PATENTS ---", "Additional IP Rights Grant",
	} {
		if !strings.Contains(libSection(t, out), want) {
			t.Errorf("%q is missing", want)
		}
	}
	if !strings.Contains(out, "Go standard library and runtime") {
		t.Error("no section for the Go standard library")
	}
	for _, no := range []string{dir, os.TempDir(), "\r"} {
		if strings.Contains(out, no) {
			t.Errorf("%q is in the output", no)
		}
	}
	again, err := generate(t, dir, "linux/amd64")
	if err != nil || again != out {
		t.Errorf("a second run differs (error %v)", err)
	}
}

func TestTargetOrderDoesNotMatter(t *testing.T) {
	dir := app(t, map[string]string{
		"a_windows.go": "// Copyright 2017 Windows Person\n\npackage lib\n",
		"b_arm64.go":   "// Copyright 2017 Arm Person\n\npackage lib\n",
	})
	one, err := generate(t, dir, "linux/amd64,linux/arm64,windows/amd64")
	if err != nil {
		t.Fatal(err)
	}
	two, err := generate(t, dir, "windows/amd64,linux/arm64,linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if body(one) != body(two) {
		t.Error("the order of the targets changes the sections")
	}
	for _, want := range []string{"Windows Person", "Arm Person"} {
		if !strings.Contains(one, want) {
			t.Errorf("%q is missing", want)
		}
	}
}

func body(out string) string {
	_, b, _ := strings.Cut(out, separator)
	return b
}

func TestStandardLibrary(t *testing.T) {
	dir := app(t, map[string]string{
		"/cmd/app/main.go": "package main\n\nimport (\n\t\"crypto/ecdsa\"\n\t\"math\"\n\n\t\"example.com/lib\"\n)\n\n" +
			"var _ = ecdsa.SignASN1\n\nfunc main() { lib.F(); println(math.Log(2), math.Cbrt(2), math.Sin(3)) }\n",
	})
	out, err := generate(t, dir, "linux/amd64,linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	std, _, _ := strings.Cut(out, separator+"\nexample.com/lib")
	for _, want := range []string{
		"runtime/memmove_amd64.s", "Lucent Technologies Inc.", "Vita Nuova Holdings Limited",
		"Permission is hereby granted, free of charge",
		"math/log.go", "Sun Microsystems", "software is freely granted, provided that this notice",
		"math/sin.go", "Stephen L. Moshier",
		"fiat-crypto", "Redistributions of source code must retain the above copyright",
	} {
		if !strings.Contains(std, want) {
			t.Errorf("%q is missing in the standard library section", want)
		}
	}
	if stdFiles["pkg/include/textflag.h"] == "" {
		t.Error("the headers for assembly in pkg/include are not read")
	}
	// A file with only the usual header is covered by Go's own licence file.
	if strings.Contains(std, "notice in errors/errors.go") {
		t.Error("a file with only the usual Go header is listed")
	}
}

// Every notice that the module's own licence files do not contain is copied.
func TestForeignNoticeIsCopied(t *testing.T) {
	long := strings.Repeat("// a line of text\n", 250)
	embed := func(name string) string {
		return "package lib\n\nimport _ \"embed\"\n\n//go:embed " + name + "\nvar Data string\n\nfunc F() {}\n"
	}
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"line comments", map[string]string{"x.go": "// Copyright (c) 2017 Somebody Else\n// Their terms.\n\npackage lib\n"}, []string{"Copyright (c) 2017 Somebody Else", "Their terms.", "example.com/lib/x.go"}},
		{"block comment with an empty line", map[string]string{"x.go": "/*\nCopyright 2017 Somebody Else\n\nTheir terms.\n*/\n\npackage lib\n"}, []string{"Somebody Else", "Their terms."}},
		{"after build tags", map[string]string{"x.go": "//go:build linux\n\n// Copyright 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"no year", map[string]string{"x.go": "// Copyright Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"copyright sign", map[string]string{"x.go": "// Copyright © 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"SPDX tag", map[string]string{"x.go": "// SPDX-FileCopyrightText: 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"assembly", map[string]string{"x.s": "// Copyright 2017 Somebody Else\n", "x_decl.go": "package lib\n"}, []string{"Somebody Else", "example.com/lib/x.s"}},
		{"header file", map[string]string{"x.s": "// text\n", "x.h": "/* Copyright 2017 Somebody Else */\n"}, []string{"Somebody Else", "example.com/lib/x.h"}},
		{"two holders on two lines", map[string]string{"x.go": goHeader + "// Copyright 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},

		{"known holder with a year and another one without", map[string]string{"x.go": goHeader + "// Copyright Somebody Else\n\npackage lib\n"}, []string{"Copyright Somebody Else"}},
		{"two holders on one line, the known one last", map[string]string{"x.go": "// Copyright 2017 Somebody Else, Copyright 2020 The Lib Authors\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"two holders on one line, the known one first", map[string]string{"x.go": "// Copyright 2020 The Lib Authors, (c) 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"two holders in one notice", map[string]string{"x.go": "// Copyright 2020 Somebody Else and The Lib Authors\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"holder in front of the mark", map[string]string{"x.go": "// Somebody Else, Copyright 2020 The Lib Authors\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"capitals", map[string]string{"x.go": "// COPYRIGHT 2017 SOMEBODY ELSE\n\npackage lib\n"}, []string{"SOMEBODY ELSE"}},
		{"only (c) and a year", map[string]string{"x.go": "// (c) 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"only (C), no year", map[string]string{"x.go": "// (C) Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"only the sign", map[string]string{"x.go": "// © 2017 Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"holder on the next line", map[string]string{"x.go": "// Copyright (c) 2017\n//   Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"copyright holder with a colon", map[string]string{"x.go": "// Copyright holder: Somebody Else\n\npackage lib\n"}, []string{"Somebody Else"}},
		{"holder whose name is a word of licences", map[string]string{"x.go": "// Copyright Notice Systems Ltd 2017\n\npackage lib\n"}, []string{"Notice Systems"}},
		{"after line 200", map[string]string{"x.go": goHeader + "\npackage lib\n\n" + long + "\nvar x int\n\n// Copyright 2017 Somebody Else\nvar y = x\n"}, []string{"Somebody Else"}},
		{"in a comment behind code", map[string]string{"x.go": "package lib\n\nvar y int // Copyright 2017 Somebody Else\n"}, []string{"Somebody Else"}},
		{"in a string", map[string]string{"x.go": "package lib\n\nconst Banner = `tool\n(c) 2017 Somebody Else`\n"}, []string{"Somebody Else"}},
		{"in an escaped string", map[string]string{"x.go": "package lib\n\nconst Banner = \"\\u00a9 2017 Somebody Else\"\n"}, []string{"Somebody Else"}},
		{"in a string, the year first", map[string]string{"x.go": "package lib\n\nconst Banner = \"tool 2017 (c) Somebody Else\"\n"}, []string{"Somebody Else"}},
		{"embedded text", map[string]string{"lib.go": embed("data.txt"), "data.txt": "Word list\nCopyright 2017 Somebody Else\n\nTheir terms.\n"}, []string{"Somebody Else", "Their terms.", "example.com/lib/data.txt"}},
		{"embedded HTML", map[string]string{"lib.go": embed("web/page.html"), "web/page.html": "<html><!-- page -->\n<p>&copy; 2017 Somebody Else</p></html>\n"}, []string{"Somebody Else", "example.com/lib/web/page.html"}},
		{"embedded script, outside a comment", map[string]string{"lib.go": embed("a.js"), "a.js": "var banner = '(c) 2017 Somebody Else';\n"}, []string{"Somebody Else"}},
		{"Latin-1 text", map[string]string{"x.s": "// Copyright \xa9 2017 J\xfcrgen Else\n"}, []string{"Copyright © 2017 Jürgen Else"}},
		{"old Mac line ends", map[string]string{"lib.go": embed("data.txt"), "data.txt": "Copyright 2020 The Lib Authors\rCopyright 2017 Somebody Else\r"}, []string{"The Lib Authors\nCopyright 2017 Somebody Else"}},

		{"a known holder with another licence", map[string]string{"x.go": goHeader + "// Licensed under the Other Licence 3.0.\n\npackage lib\n"}, []string{"Other Licence 3.0"}},
		{"a known holder with another full licence text", map[string]string{"x.go": goHeader + "//\n// Redistribution and use in source and binary forms are permitted.\n\npackage lib\n"}, []string{"Redistribution and use"}},
		{"a known holder with terms in other words", map[string]string{"x.go": goHeader + "// This file may be copied without restriction.\n\npackage lib\n"}, []string{"may be copied"}},
		{"a holder with a second licence", map[string]string{
			"x.go": "// Copyright 2017 Somebody Else\n// Licensed under First.\n\npackage lib\n",
			"y.go": "// Copyright 2017 Somebody Else\n// Licensed under Second.\n\npackage lib\n",
		}, []string{"Licensed under First.", "Licensed under Second."}},
		{"empty line between notice and licence", map[string]string{"x.go": "// Copyright 2017 Somebody Else\n\n// " + mitText + "\n\n// to deal in the Software\n\npackage lib\n"}, []string{"Somebody Else", mitText, "to deal in the Software"}},
		{"licence text below the package clause", map[string]string{"x.go": "// Copyright 2017 Somebody Else\n\npackage lib\n\n/*\n" + mitText + "\n*/\n"}, []string{"Somebody Else", mitText}},
		{"licence text without a holder", map[string]string{"x.go": goHeader + "\npackage lib\n\n// This code is hereby placed in the public domain.\nvar x int\n"}, []string{"placed in the public domain"}},
		{"SPDX identifier of another licence", map[string]string{"x.go": "// SPDX-License-Identifier: BSD-3-Clause\n\npackage lib\n"}, []string{"SPDX-License-Identifier: BSD-3-Clause"}},
		{"reference to a kind of licence the module does not have", map[string]string{"x.go": goHeader + "// Use of this source code is governed by a BSD-style\n// license that can be found in the LICENSE file.\n\npackage lib\n"}, []string{"BSD-style"}},

		{"licence file beside a linked package", map[string]string{
			"lib.go":          "package lib\n\nimport \"example.com/lib/deep/sub\"\n\nfunc F() { sub.G() }\n",
			"deep/sub/sub.go": "package sub\n\nfunc G() {}\n", "deep/License.txt": "Deep terms.\n", "deep/sub/NOTICE.md": "Sub notice.\n",
		}, []string{"--- deep/License.txt ---", "Deep terms.", "--- deep/sub/NOTICE.md ---", "Sub notice."}},
		{"directory of licences", map[string]string{"LICENSES/MIT.txt": "Text in a directory.\n"}, []string{"--- LICENSES/MIT.txt ---", "Text in a directory."}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := generate(t, app(t, c.files), "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			got := libSection(t, out)
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("%q is missing in:\n%s", want, got)
				}
			}
		})
	}
}

func TestCoveredTextIsNotCopied(t *testing.T) {
	bsd := "Copyright 2020 The Lib Authors.\n\nRedistribution and use in source and binary forms, with or without\nmodification, are permitted provided that the following conditions are met.\n"
	apache := "Apache License\nVersion 2.0, January 2004\n\nCopyright 2020 The Lib Authors\n"
	cases := map[string]map[string]string{
		"own holder, other year":    {"x.go": "// Copyright 2022 The Lib Authors\n// Marked text.\n\npackage lib\n"},
		"own licence text repeated": {"x.go": "// Copyright (c) 2021 The Lib Authors.\n// Permission is hereby granted\n// to everybody.\n//\n// Marked text.\n\npackage lib\n"},
		"reference to the licence file": {"LICENSE": bsd, "x.go": goHeader + "// Use of this source code is governed by a BSD-style\n// license that can be found in the LICENSE file.\n\n" +
			"// Marked text.\npackage lib\n"},
		"usual Apache header": {"LICENSE": apache, "x.go": "/*\n * Copyright 2021 The Lib Authors.\n *\n * Licensed under the Apache License, Version 2.0 (the \"License\");\n" +
			" * you may not use this file except in compliance with the License.\n * You may obtain a copy of the License at\n *\n *     http://www.apache.org/licenses/LICENSE-2.0\n *\n" +
			" * Unless required by applicable law or agreed to in writing, software\n * distributed under the License is distributed on an \"AS IS\" BASIS,\n" +
			" * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n * See the License for the specific language governing permissions and\n" +
			" * limitations under the License.\n *\n * Marked text.\n */\n\npackage lib\n"},
		"test file":             {"x_test.go": "// Copyright 2016 Somebody Else\n// Marked text.\n\npackage lib\n"},
		"file for another host": {"x_plan9.go": "// Copyright 2016 Somebody Else\n// Marked text.\n\npackage lib\n"},
		"function call":         {"x.go": "package lib\n\n// Marked text: f(c) and lower(c) are calls.\nfunc g(c int) int { return (c) }\n"},
		"word in a name":        {"x.go": "package lib\n\n// Marked text.\nvar copyrightCount int\n"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := generate(t, app(t, files), "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			if got := libSection(t, out); strings.Contains(got, "Marked text") {
				t.Errorf("copied although the licence files cover it:\n%s", got)
			}
		})
	}
}

// The documentation of a package is not copied with the notice above it, any
// other comment there is.
func TestPackageDocumentation(t *testing.T) {
	out, err := generate(t, app(t, map[string]string{
		"x.go": "// Copyright 2017 Somebody Else\n\n// Package lib is documented here.\npackage lib\n",
		"y.go": "// Copyright 2017 Another Person\n\n// You can do what you like with it.\npackage lib\n",
	}), "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	got := libSection(t, out)
	if !strings.Contains(got, "Somebody Else") || !strings.Contains(got, "do what you like") || strings.Contains(got, "documented here") {
		t.Errorf("want the notices and terms without the documentation:\n%s", got)
	}
}

func TestSameNoticeOnce(t *testing.T) {
	h := "// Copyright 2017 Somebody Else\n// Their terms.\n\npackage lib\n"
	out, err := generate(t, app(t, map[string]string{"x.go": h, "y.go": h}), "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "Their terms."); n != 1 {
		t.Errorf("the same notice is there %d times, want once", n)
	}
}

// The files of the main module are linked too: code taken over from elsewhere
// keeps its notice.
func TestOwnFilesWithForeignNotice(t *testing.T) {
	dir := app(t, map[string]string{
		"/LICENSE":          "Copyright 2026 The Owner\n",
		"/cmd/app/copy.go":  "// Copyright 2017 Somebody Else\n// Their terms.\n\npackage main\n",
		"/cmd/app/other.go": "// Copyright 2026 The Owner\n// Own text.\n\npackage main\n",
		"/cmd/app/plan.go":  "// Own text: (c) the third point; licensed under a plan.\n\npackage main\n",
	})
	out, err := generate(t, dir, "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "example.com/app/cmd/app/copy.go") || !strings.Contains(out, "Their terms.") {
		t.Errorf("the foreign notice in an own file is missing:\n%s", body(out))
	}
	if strings.Contains(out, "Own text") {
		t.Error("an own file without a foreign notice is listed")
	}
}

func TestStops(t *testing.T) {
	embed := "package lib\n\nimport _ \"embed\"\n\n//go:embed data.bin\nvar Data []byte\n\nfunc F() {}\n"
	cases := []struct {
		name  string
		files map[string]string
		mains []string
		want  string
	}{
		{"no licence file", map[string]string{"LICENSE": ""}, nil, "example.com/lib v0.0.0 has no licence file"},
		{"only a NOTICE", map[string]string{"LICENSE": "", "NOTICE": "x\n"}, nil, "example.com/lib v0.0.0 has no licence file"},
		{"only a Go file named licence", map[string]string{"LICENSE": "", "license.go": "package lib\n"}, nil, "example.com/lib v0.0.0 has no licence file"},
		{"empty licence file", map[string]string{"LICENSE": " \n"}, nil, "example.com/lib v0.0.0 has no licence file"},
		{"replaced MPL-2.0 module", map[string]string{"LICENSE": mplText}, nil, "is MPL-2.0 and replaced by ./lib"},
		{"missing main package", nil, []string{"./cmd/does-not-exist"}, "go list failed"},
		{"notice without a holder", map[string]string{"x.go": "package lib\n\nvar x = 1 // Copyright 2017\n"}, nil, "example.com/lib/x.go"},
		{"binary file", map[string]string{"lib.go": embed, "data.bin": "a\x00b"}, nil, "example.com/lib/data.bin"},
		{"object file", map[string]string{"x_linux_amd64.syso": "a\x00b"}, nil, "example.com/lib/x_linux_amd64.syso"},
		{"included file that is not found", map[string]string{"x.s": "#include \"gone.h\"\n"}, nil, "example.com/lib/x.s"},
		{"Go file that cannot be read", map[string]string{"x.go": "package lib\n\n/* no end\n"}, nil, "x.go"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := generate(t, app(t, c.files), "linux/amd64", c.mains...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want one with %q", err, c.want)
			}
			if out != "" {
				t.Error("a file was written although the program stopped")
			}
		})
	}
}

func TestStopsKeepTheOldFile(t *testing.T) {
	dir := app(t, map[string]string{"LICENSE": ""})
	old := filepath.Join(dir, "NOTICES")
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(dir, []string{"-o", old, "-targets", "linux/amd64", "./cmd/app"}, &bytes.Buffer{}); err == nil {
		t.Fatal("no error")
	}
	if b, err := os.ReadFile(old); err != nil || string(b) != "old" { //nolint:gosec // the test's own file
		t.Errorf("the old file changed: %q, %v", b, err)
	}
	left := 0
	_ = filepath.WalkDir(dir, func(p string, _ fs.DirEntry, _ error) error {
		if strings.Contains(filepath.Base(p), "NOTICES") {
			left++
		}
		return nil
	})
	if left != 1 {
		t.Errorf("%d files named NOTICES, want only the old one", left)
	}
}

func TestIncludedFileOfAnotherDirectory(t *testing.T) {
	out, err := generate(t, app(t, map[string]string{
		"x.s":        "#include \"textflag.h\"\n#include \"../lib/inc/far.h\"\n",
		"inc/far.h":  "#include \"near.h\"\n",
		"inc/near.h": "// Copyright 2017 Somebody Else\n",
	}), "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if got := libSection(t, out); !strings.Contains(got, "example.com/lib/inc/near.h") || !strings.Contains(got, "Somebody Else") {
		t.Errorf("the notice of the included file is missing:\n%s", got)
	}
}

func TestLicenceFileNames(t *testing.T) {
	for _, name := range []string{"COPYING", "License.md", "LICENCE", "UNLICENSE", "COPYRIGHT", "MIT-LICENSE.txt"} {
		out, err := generate(t, app(t, map[string]string{"LICENSE": "", name: "Marked text.\n"}), "linux/amd64")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(libSection(t, out), "--- "+name+" ---") {
			t.Errorf("%s is not copied", name)
		}
	}
}

// Only the title line marks a module as MPL-2.0, not a mention of it.
func TestMentionOfMPLIsNotMPL(t *testing.T) {
	out, err := generate(t, app(t, map[string]string{
		"LICENSE": "MIT License. Some files compare it with the Mozilla Public License Version 2.0 in prose,\nand others with the Mozilla Public License Version 2.0\n",
	}), "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Source code:") {
		t.Error("a source pointer for a licence that only mentions the MPL")
	}
}

func TestSourcePointer(t *testing.T) {
	if got, want := sourceURL("github.com/BurntSushi/toml", "v1.2.3"), "https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.2.3.zip"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestUsage(t *testing.T) {
	dir := app(t, nil)
	for _, args := range [][]string{{"-targets", "linux/amd64"}, {"./cmd/app"}, {"-targets", "linux", "./cmd/app"}} {
		if err := run(dir, append([]string{"-o", filepath.Join(t.TempDir(), "o")}, args...), &bytes.Buffer{}); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

// A binary file on the reviewed list still stops the program when a new
// version of it holds a notice.
func TestReviewedBinaryFile(t *testing.T) {
	local := filepath.Join(t.TempDir(), "x")
	for name := range binaryFiles {
		for text, stops := range map[string]bool{"a\x00b": false, "\x00Copyright 2017": true, "\x00C\x00o\x00p\x00y\x00r\x00i\x00g\x00h\x00t\x00": true, "\x00© 2017": true} {
			if err := os.WriteFile(local, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := foreignNotices(map[string]string{name: local}, "", false); (err != nil) != stops {
				t.Errorf("%q: error %v, want one: %v", text, err, stops)
			}
		}
	}
}

func TestGoFileThatCannotBeScanned(t *testing.T) {
	if _, err := split("x.go", "package lib\n\n/* no end\n"); err == nil {
		t.Error("no error")
	}
}
