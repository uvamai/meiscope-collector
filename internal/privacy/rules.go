package privacy

import (
	"crypto/tls"
	"encoding/asn1"
	"errors"
	"regexp"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/hostmask"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// The words and patterns that may stay readable. They are the core's, with
// four narrower ones: a cipher suite is one that Go knows, digits have a
// greatest length, and a key id keeps to the 128 characters of the contract. testdata/vectors.json of package
// hostmask holds examples for both sides.
var (
	sources    = []string{"osquery", "entra_id", "defender_tvm", "azure_app_gateway", "azure_app_service", "azure_key_vault"}
	outcomes   = []string{submit.OutcomeReached, submit.OutcomeRefused, submit.OutcomeTimeout, submit.OutcomeTLSFailed, submit.OutcomeCertSeen}
	ctSources  = []string{submit.CTSourceLog, submit.CTSourceCertSpotter, submit.CTSourceCrtSh}
	custodies  = []string{submit.KeyPresent, submit.KeyAbsent, submit.KeyUnknown}
	storeTypes = []string{submit.StoreJKS, submit.StorePKCS12, submit.StorePEM, submit.StoreNSS, submit.StoreOther}

	tlsVersions  = []string{"SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}
	tlsProtocols = []string{
		"tls", "https", "ldaps", "smtps", "imaps", "pop3s", "winrm-https",
		"smtp-starttls", "imap-starttls", "pop3-starttls", "ldap-starttls", "rdp", "postgres", "mysql", "mssql",
	}
	tlsPlugins = []string{"probe"}
	alpns      = []string{"h2", "http/1.1"}

	sha1Hex      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Hex    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	serial       = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:?[0-9A-Fa-f]{2}){0,20}$`)
	hexDigits    = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	keyID        = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:?[0-9A-Fa-f]{2}){7,63}$`)
	keyAlgorithm = regexp.MustCompile(`(?i)^(rsaEncryption|RSA|rsassaPss|dsaEncryption|DSA|id-ecPublicKey|EC|ECC|ECDSA|ED25519|ED448)$`)
	keyStrength  = regexp.MustCompile(`^[0-9]{1,5}$`)
	signing      = regexp.MustCompile(`(?i)^((md5|sha1|sha224|sha256|sha384|sha512)(RSA|ECDSA|WithRSAEncryption)|ecdsa-with-SHA(1|224|256|384|512)|rsassaPss|ED25519|ED448)$`)
	owner        = regexp.MustCompile(`^([0-9]{1,10}|S-1-5-(18|19|20))$`)
	permissions  = regexp.MustCompile(`^[0-7]{3,4}$`)
)

const maxKeyID = 128

// cipherSuites are the names that crypto/tls gives. The core takes more.
var cipherSuites = func() (names []string) {
	for _, c := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		names = append(names, c.Name)
	}
	return names
}()

// curveBits are the names of curves that osquery reports as key strength.
var curveBits = map[string]string{
	"secp224r1": "224", "prime256v1": "256", "secp256r1": "256", "secp384r1": "384", "secp521r1": "521",
}

// signingNames translates the names of crypto/x509. RSA-PSS loses its hash:
// the core has one name for all.
var signingNames = map[string]string{
	"MD5-RSA": "md5RSA", "SHA1-RSA": "sha1RSA", "SHA256-RSA": "sha256RSA", "SHA384-RSA": "sha384RSA", "SHA512-RSA": "sha512RSA",
	"ECDSA-SHA1": "ecdsa-with-SHA1", "ECDSA-SHA256": "ecdsa-with-SHA256", "ECDSA-SHA384": "ecdsa-with-SHA384", "ECDSA-SHA512": "ecdsa-with-SHA512",
	"SHA256-RSAPSS": "rsassaPss", "SHA384-RSAPSS": "rsassaPss", "SHA512-RSAPSS": "rsassaPss",
}

// value is a readable text that may be left out.
type value struct {
	field string
	at    *string
	fits  func(string) bool
	// fix, if not nil, gives a value that does not fit another spelling.
	fix func(string) string
}

func one(words []string) func(string) bool {
	return func(s string) bool { return slices.Contains(words, s) }
}

func never(string) bool { return false }

// values returns the readable texts of o that may be left out. Both Apply and
// Check go through this list.
func values(o *submit.Observation) []value {
	var v []value
	if t := o.TLS; t != nil {
		v = append(v,
			value{"tls.version", &t.Version, one(tlsVersions), nil},
			value{"tls.cipher_suite", &t.CipherSuite, one(cipherSuites), nil},
			value{"tls.alpn", &t.ALPN, one(alpns), nil},
			value{"tls.protocol", &t.Protocol, one(tlsProtocols), nil},
			value{"tls.plugin", &t.Plugin, one(tlsPlugins), nil},
		)
	}
	if o.Adapter == nil {
		return v
	}
	if c := o.Adapter.Certificate; c != nil {
		id := func(s string) bool { return len(s) <= maxKeyID && keyID.MatchString(s) }
		v = append(v,
			value{"adapter.certificate.subject", &c.Subject, never, nil},
			value{"adapter.certificate.issuer", &c.Issuer, never, nil},
			value{"adapter.certificate.common_name", &c.CommonName, never, nil},
			value{"adapter.certificate.serial", &c.Serial, serial.MatchString, padSerial},
			value{"adapter.certificate.subject_key_id", &c.SubjectKeyID, id, nil},
			value{"adapter.certificate.authority_key_id", &c.AuthorityKeyID, id, nil},
			value{"adapter.certificate.key_algorithm", &c.KeyAlgorithm, keyAlgorithm.MatchString, nil},
			value{"adapter.certificate.key_strength", &c.KeyStrength, keyStrength.MatchString, func(s string) string { return curveBits[s] }},
			value{"adapter.certificate.signing_algorithm", &c.SigningAlgorithm, signing.MatchString, func(s string) string { return signingNames[s] }},
		)
	}
	if f := o.Adapter.File; f != nil {
		v = append(v,
			value{"adapter.file.owner", &f.Owner, owner.MatchString, nil},
			value{"adapter.file.permissions", &f.Permissions, permissions.MatchString, nil},
			value{"adapter.file.store_type", &f.StoreType, one(storeTypes), nil},
		)
	}
	return v
}

// padSerial writes the leading zero that some sources drop. With an even
// number of digits the result does not fit either. Half a byte
// cannot be told from the start of an IPv6 address by the core.
func padSerial(s string) string {
	if hexDigits.MatchString(s) {
		return "0" + s
	}
	return s
}

// mask brings o into the form of metadata-only mode, or returns why it has
// none.
func (p Policy) mask(o *submit.Observation, c *Counts) Reason {
	if _, r := required(o); r != "" {
		return r
	}
	if r := p.maskTarget(&o.Target); r != "" {
		return r
	}
	if len(o.ServedChain) > 0 {
		n := goodChain(o.ServedChain)
		if n == 0 {
			return BadLeaf
		}
		if n < len(o.ServedChain) {
			o.ServedChain = o.ServedChain[:n]
			c.leaveOut("served_chain")
		}
	}
	for _, v := range values(o) {
		if *v.at == "" || v.fits(*v.at) {
			continue
		}
		if v.fix != nil {
			if s := v.fix(*v.at); v.fits(s) {
				*v.at = s
				continue
			}
		}
		*v.at = ""
		if _, always := alwaysOut[v.field]; !always {
			c.leaveOut(v.field)
		}
	}
	// What Check would refuse must not stop the others of its batch.
	if _, r := fault(o); r != "" {
		return r
	}
	return ""
}

var alwaysOut = map[string]struct{}{
	"adapter.certificate.subject": {}, "adapter.certificate.issuer": {}, "adapter.certificate.common_name": {},
}

// maskTarget hashes the locator of a new observation, whose host is clear.
//
// If the host is a hash, the observation was masked before, and nothing is
// hashed: its path and store must have their form already, which fault checks
// at the end. Only the host decides that. A path or store name can look like a hash because somebody
// chose it so, a host that is accepted cannot. Path and store come first:
// their hashes need the clear host.
func (p Policy) maskTarget(t *submit.Target) Reason {
	if hostmask.IsHashed(t.Host) {
		return ""
	}
	key := p.key()
	var err error
	if t.Path != "" || t.Kind == submit.KindFile {
		if t.Path, err = hostmask.HashPath(key, t.Host, t.Path); err != nil {
			return reasonOf(err)
		}
	}
	if t.Store != "" || t.Kind == submit.KindStore {
		if t.Store, err = hostmask.MaskStore(key, t.Host, t.Store); err != nil {
			return reasonOf(err)
		}
	}
	if t.SNI != "" {
		if hostmask.CheckName(t.SNI) != nil {
			return BadHost
		}
		if t.SNI, err = hostmask.Hash(key, t.SNI); err != nil {
			return reasonOf(err)
		}
	}
	hash := hostmask.Hash
	switch t.Kind {
	case submit.KindStore, submit.KindFile:
		hash = hostmask.HashAdapterHost
	case submit.KindCTLog:
		if hostmask.CheckName(t.Host) != nil {
			return BadHost
		}
	}
	if t.Host, err = hash(key, t.Host); err != nil {
		return reasonOf(err)
	}
	return ""
}

func reasonOf(err error) Reason {
	switch {
	case errors.Is(err, hostmask.ErrBadHost), errors.Is(err, hostmask.ErrBadName):
		return BadHost
	case errors.Is(err, hostmask.ErrBadPath):
		return BadPath
	case errors.Is(err, hostmask.ErrBadStore):
		return BadStore
	case errors.Is(err, hostmask.ErrLongMask):
		return LongStore
	}
	return NotAllowed
}

// fault returns the first field of o that is not in the form of metadata-only
// mode, and the reason to drop o for it.
func fault(o *submit.Observation) (string, Reason) {
	if f, r := required(o); f != "" {
		return f, r
	}
	if f := targetFault(&o.Target); f != "" {
		return f, BadHost
	}
	if goodChain(o.ServedChain) != len(o.ServedChain) {
		return "served_chain", BadLeaf
	}
	for _, v := range values(o) {
		if *v.at != "" && !v.fits(*v.at) {
			return v.field, NotAllowed
		}
	}
	return "", ""
}

func targetFault(t *submit.Target) string {
	switch {
	case !hostmask.IsHashed(t.Host):
		return "target.host"
	case t.SNI != "" && !hostmask.IsHashed(t.SNI):
		return "target.sni"
	case (t.Path != "" || t.Kind == submit.KindFile) && !hostmask.IsForm(hostmask.PathPrefix, t.Path):
		return "target.path"
	case (t.Store != "" || t.Kind == submit.KindStore) && !hostmask.StoreMasked(t.Store):
		return "target.store"
	}
	return ""
}

// required checks what cannot be repaired or left out: the kind of the
// observation, its fixed words and digests, and the fields of cloud
// resources, which this mode does not send.
func required(o *submit.Observation) (string, Reason) {
	t := &o.Target
	var method string
	switch t.Kind {
	case submit.KindHostPortSNI:
		method = submit.MethodProbe
	case submit.KindCTLog:
		method = submit.MethodCT
	case submit.KindStore, submit.KindFile:
		method = submit.MethodAdapter
	default:
		return "target.kind", NotAllowed
	}
	local := method == submit.MethodAdapter
	first := ""
	bad := func(is bool, field string) {
		if is && first == "" {
			first = field
		}
	}
	bad(o.Method != method, "method")
	bad(!slices.Contains(outcomes, o.Outcome), "outcome")
	bad(o.Origin != "" && (o.Origin != submit.OriginSearch || method != submit.MethodProbe), "origin")
	bad(!local && t.Path != "", "target.path")
	bad(t.Kind != submit.KindStore && t.Store != "", "target.store")
	bad(t.Kind != submit.KindHostPortSNI && t.SNI != "", "target.sni")
	bad(local && len(o.ServedChain) != 0, "served_chain") // no adapter sends certificates
	bad(t.Provider != "", "target.provider")
	bad(t.ResourceID != "", "target.resource_id")
	bad(t.ResourceType != "", "target.resource_type")
	bad(t.Region != "", "target.region")
	if e := o.CTEntry; e != nil {
		bad(!slices.Contains(ctSources, e.Source), "ct_entry.source")
		bad(len(e.LogID) != 0 && len(e.LogID) != 32, "ct_entry.log_id")
	}
	if a := o.Adapter; a != nil {
		bad(!local, "adapter")
		bad(!slices.Contains(sources, a.Source), "adapter.source")
		bad(a.RenewalMode != "", "adapter.renewal_mode")
		bad(len(a.Bindings) != 0, "adapter.bindings")
		if c := a.Certificate; c != nil {
			bad(!sha1Hex.MatchString(c.SHA1), "adapter.certificate.sha1")
		}
		if f := a.File; f != nil {
			bad(!sha256Hex.MatchString(f.SHA256), "adapter.file.sha256")
		}
		if c := a.Custody; c != nil {
			bad(!slices.Contains(custodies, c.KeyCustody), "adapter.custody.key_custody")
			bad(c.KeyExportable != nil, "adapter.custody.key_exportable")
		}
		for i := range a.Findings {
			f := &a.Findings[i]
			bad(f.Code != submit.FindingKeystoreNotParsed, "adapter.findings.code")
			bad(f.NotAfter != nil, "adapter.findings.not_after")
			bad(f.CredentialID != "", "adapter.findings.credential_id")
		}
	}
	if first != "" {
		return first, NotAllowed
	}
	return "", ""
}

// goodChain returns how many certificates at the start of the chain are
// exactly one DER SEQUENCE each. What follows such a one could be any text.
// More is not asked: public logs hold certificates that crypto/x509 refuses.
func goodChain(chain [][]byte) int {
	for i, der := range chain {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(der, &v)
		if err != nil || len(rest) != 0 || v.Class != asn1.ClassUniversal || v.Tag != asn1.TagSequence || !v.IsCompound {
			return i
		}
	}
	return len(chain)
}
