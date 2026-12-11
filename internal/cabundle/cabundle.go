// Package cabundle is the Meiscope CA bundle built into the collector: the
// trust anchors for the core's collector endpoint, which enrol trusts by
// default and alone (design §5.4, AC-G3-14). It holds public CA certificates
// only, never a private key.
//
// Source: meiscope-collector-ca.pem in this directory, committed to git
// through a reviewed pull request, with its SHA-256 in
// meiscope-collector-ca.pem.sha256. The build embeds the file, so every
// release artefact (binaries, deb, rpm, container image) carries the same
// bytes, and the release signatures cover them. Nothing is fetched at build
// time and the build needs no credentials. Rotation is described in
// docs/install.md ("The Meiscope CA bundle").
package cabundle

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	_ "embed" // the bundle file
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

//go:embed meiscope-collector-ca.pem
var embedded []byte

// PEM returns a copy of the built-in bundle; empty when this build carries
// none.
func PEM() []byte { return bytes.Clone(embedded) }

// SHA256 is the hex SHA-256 of b, as sha256sum prints it for the file.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Check accepts a bundle of one or more PEM CERTIFICATE blocks, each a CA
// certificate that may sign certificates, and nothing else: any other block
// (a private key above all) or stray text is refused.
func Check(b []byte) error {
	rest := bytes.TrimSpace(b)
	if len(rest) == 0 {
		return errors.New("the CA bundle is empty")
	}
	n := 0
	for len(rest) > 0 {
		blk, r := pem.Decode(rest)
		if blk == nil {
			return errors.New("the CA bundle holds text that is not a PEM block")
		}
		if blk.Type != "CERTIFICATE" {
			return fmt.Errorf("the CA bundle holds a %q block: only CERTIFICATE blocks are allowed", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return fmt.Errorf("the CA bundle's certificate %d: %w", n+1, err)
		}
		if !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("the CA bundle's certificate %d (%s) is not a CA certificate", n+1, c.Subject)
		}
		n++
		rest = bytes.TrimSpace(r)
	}
	return nil
}
