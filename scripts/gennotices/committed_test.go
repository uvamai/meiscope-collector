package main

import (
	"os"
	"strings"
	"testing"
)

// The committed file of this repository. scripts/licence-check.sh also
// generates it again and compares.
func TestCommittedFile(t *testing.T) {
	b, err := os.ReadFile("../../THIRD-PARTY-NOTICES")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Targets: linux/amd64 linux/arm64 windows/amd64\n",
		"--- notice in filippo.io/age/internal/bech32/bech32.go ---", "Takatoshi Nakagawa",
		"--- notice in google.golang.org/protobuf/types/known/timestamppb/timestamp.pb.go ---", "Copyright 2008 Google Inc.",
		"--- notice in github.com/google/certificate-transparency-go/x509/ptr_sysptr_windows.go ---",
		"--- notice in runtime/memmove_amd64.s ---", "Lucent Technologies Inc.", "Vita Nuova Holdings Limited",
		"--- notice in math/log.go ---", "Sun Microsystems", "Stephen L. Moshier", "fiat-crypto",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%q is missing", want)
		}
	}
}
