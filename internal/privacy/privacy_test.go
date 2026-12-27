package privacy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/hostmask"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

var testKey = func() (k [32]byte) {
	for i := range k {
		k[i] = byte(i)
	}
	return k
}()

// publicID belongs to the public example of testdata/vectors.json.
const publicID = "6nmhj6dztakktlgr"

func masked(t testing.TB) Policy {
	t.Helper()
	p, err := newMetadataOnly(&testKey, publicID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func to[T any](v T) *T { return &v }

var (
	at      = time.Date(2026, 10, 24, 0, 0, 0, 0, time.UTC)
	der     = []byte{0x30, 3, 2, 1, 1}
	sha1Ok  = strings.Repeat("0a", 20)
	sha2Ok  = strings.Repeat("0b", 32)
	hashed  = "h1:53u4fjqyhb4fillokeg7wieho7sjqzqq7qb6wys57vhv2pfl4ywq" // web01, main key
	hashedA = "h1:ipazn2pbkpjevrvtjhho6ixqwel2s74eo5f2igkabazvxkk3xccq" // web01, adapter key
)

func probe() submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindHostPortSNI, Host: "web01", Port: 443, SNI: "WEB01."}, Method: submit.MethodProbe,
		ObservedAt: at, Outcome: submit.OutcomeReached, ServedChain: [][]byte{der, der},
		TLS: &submit.TLSParams{Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "h2", OCSPStapled: to(true), Protocol: "https", Plugin: "probe"},
	}
}

func ctEntry() submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindCTLog, Host: "web01", Port: 443}, Method: submit.MethodCT, ObservedAt: at, Outcome: submit.OutcomeCertSeen,
		ServedChain: [][]byte{der}, CTEntry: &submit.CTEntry{Source: submit.CTSourceLog, LogID: make([]byte, 32), EntryIndex: to(int64(7)), Timestamp: to(at)},
	}
}

func store() submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindStore, Host: "web01", Store: "windows/LocalMachine/MY"}, Method: submit.MethodAdapter, ObservedAt: at, Outcome: submit.OutcomeReached,
		Adapter: &submit.AdapterEvidence{Source: "osquery", Certificate: &submit.CertificateMetadata{
			SHA1: sha1Ok, Serial: "0a", NotBefore: to(at), NotAfter: to(at), CA: to(false), SelfSigned: to(true), KeyAlgorithm: "RSA", KeyStrength: "2048",
			SigningAlgorithm: "sha256RSA", SubjectKeyID: "0123456789abcdef", AuthorityKeyID: "0123456789abcdef",
		}},
	}
}

func file() submit.Observation {
	return submit.Observation{
		Target: submit.Target{Kind: submit.KindFile, Host: "web01", Path: "/etc/ssl/web01.p12"}, Method: submit.MethodAdapter, ObservedAt: at, Outcome: submit.OutcomeReached,
		Adapter: &submit.AdapterEvidence{
			Source: "osquery", File: &submit.FileDigest{SHA256: sha2Ok, Size: to(int64(1)), MTime: to(at), Owner: "0", Permissions: "0600", StoreType: "pkcs12"},
			Custody: &submit.Custody{KeyCustody: submit.KeyUnknown}, Findings: []submit.Finding{{Code: submit.FindingKeystoreNotParsed}},
		},
	}
}

func apply(t testing.TB, p Policy, obs ...submit.Observation) ([]submit.Observation, Counts) {
	t.Helper()
	out, c, err := p.Apply(obs)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(out); err != nil {
		t.Fatalf("Check refuses what Apply made: %v", err)
	}
	again, c2, err := p.Apply(out)
	if err != nil || !c2.Empty() || !reflect.DeepEqual(again, out) {
		t.Fatalf("applied twice: %v, %v", c2, err)
	}
	return out, c
}

type vectorFile struct {
	Hosts []struct {
		Inputs []string
		Hash   string
	}
	AdapterHosts []struct {
		Inputs []string
		Hash   string
	} `json:"adapter_hosts"`
	Paths        []struct{ Host, Path, Hash string }
	Stores       []struct{ Host, Store, Masked string }
	RefusedHosts []string `json:"refused_hosts"`
	Addresses    []string `json:"addresses_that_are_no_name"`
	KeyID        string   `json:"key_id"`
	Fields       struct {
		Kept      map[string][]string
		LeftOut   map[string][]string          `json:"left_out"`
		BySender  map[string][]string          `json:"left_out_by_the_sender"`
		Rewritten map[string]map[string]string `json:"rewritten"`
	}
}

func vectors(t testing.TB) (v vectorFile) {
	t.Helper()
	b, err := os.ReadFile("../hostmask/testdata/vectors.json")
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil || len(v.Hosts)*len(v.AdapterHosts)*len(v.Paths)*len(v.Stores)*len(v.RefusedHosts)*len(v.Addresses)*len(v.Fields.Kept)*len(v.Fields.LeftOut)*len(v.Fields.BySender)*len(v.Fields.Rewritten) == 0 {
		t.Fatal("vectors: ", err)
	}
	return v
}

// TestTargets: which key and form each place gets.
func TestTargets(t *testing.T) {
	p, v := masked(t), vectors(t)
	for _, c := range v.Hosts {
		for _, in := range c.Inputs {
			a := probe()
			a.Target.Host, a.Target.SNI = in, ""
			obs := []submit.Observation{a}
			if hostmask.CheckName(in) == nil {
				b, c := probe(), ctEntry()
				b.Target.SNI, c.Target.Host = in, in
				obs = append(obs, b, c)
			}
			out, _ := apply(t, p, obs...)
			if len(out) != len(obs) || out[0].Target.Host != c.Hash || out[0].Target.SNI != "" {
				t.Fatalf("%q: %+v", in, out)
			}
			if len(out) == 3 && (out[1].Target.SNI != c.Hash || out[1].Target.Host != hashed || out[2].Target.Host != c.Hash) {
				t.Errorf("%q as SNI and log: %+v, %+v", in, out[1].Target, out[2].Target)
			}
		}
	}
	for _, c := range v.AdapterHosts {
		for _, in := range c.Inputs {
			a, b := store(), file()
			a.Target.Host, b.Target.Host = in, in
			if out, _ := apply(t, p, a, b); len(out) != 2 || out[0].Target.Host != c.Hash || out[1].Target.Host != c.Hash {
				t.Errorf("%q of an adapter: %+v", in, out)
			}
		}
	}
	for _, c := range v.Paths {
		a, b := file(), store()
		a.Target.Host, a.Target.Path, b.Target.Host, b.Target.Path = c.Host, c.Path, c.Host, c.Path
		if out, _ := apply(t, p, a, b); len(out) != 2 || out[0].Target.Path != c.Hash || out[1].Target.Path != c.Hash {
			t.Errorf("path %q: %+v", c.Path, out)
		}
	}
	for _, c := range v.Stores {
		a := store()
		a.Target.Host, a.Target.Store = c.Host, c.Store
		if out, _ := apply(t, p, a); len(out) != 1 || out[0].Target.Store != c.Masked {
			t.Errorf("store %q: %+v", c.Store, out)
		}
	}
	bad := func(what string, o submit.Observation) {
		if out, c := apply(t, p, o); len(out) != 0 || !maps.Equal(c.Dropped, map[Reason]int{BadHost: 1}) {
			t.Errorf("%s: %+v, %v", what, out, c)
		}
	}
	for _, h := range v.RefusedHosts {
		a, b, c, d := probe(), store(), file(), probe()
		a.Target.Host, b.Target.Host, c.Target.Host, d.Target.SNI = h, h, h, h
		if !hostmask.IsHashed(h) { // a hashed host is TestMaskedBefore
			bad("host "+h, a)
			bad("store host "+h, b)
			bad("file host "+h, c)
		}
		if h != "" {
			bad("SNI "+h, d)
		}
	}
	for _, h := range v.Addresses {
		a, b := probe(), ctEntry()
		a.Target.SNI, b.Target.Host = h, h
		bad("SNI "+h, a)
		bad("log "+h, b)
	}
}

// TestMaskedBefore: only the host says whether an observation is new. Beside
// a clear host everything is hashed, whatever it looks like; beside a hash
// nothing is.
func TestMaskedBefore(t *testing.T) {
	p := masked(t)
	const encoded = "mrrtamjoobqxs4tpnrwc4y3pojyc4zlymfwxa3dfeaqgu43nnf2a" // a readable name in base32
	pathLike, storeLike := "/p1:"+encoded, "s1:"+encoded
	if !hostmask.IsForm(hostmask.PathPrefix, pathLike) || !hostmask.StoreMasked("windows/"+storeLike) {
		t.Fatal("not a test of values that look like a hash")
	}
	a, b := file(), store()
	a.Target.Path, b.Target.Store = pathLike, "windows/"+storeLike
	out, _ := apply(t, p, a, b)
	if j, _ := json.Marshal(out); len(out) != 2 || bytes.Contains(j, []byte(encoded)) {
		t.Errorf("a chosen name passed: %s", j)
	}
	a.Target.Host, b.Target.Host = hashedA, hashedA
	if out, _ := apply(t, p, a, b); len(out) != 2 || out[0].Target != a.Target || out[1].Target != b.Target {
		t.Errorf("changed though masked before: %+v", out)
	}
	c := probe()
	c.Target.Host = hashed
	a.Target.Path, b.Target.Store = "/etc/ssl/web01.p12", "windows/web01 app"
	d := probe()
	d.Target.SNI = hashed
	if out, n := apply(t, p, a, b, c, d); len(out) != 0 || n.Dropped[BadHost] != 4 {
		t.Errorf("clear and hashed values together: %+v, %v", out, n)
	}
}

func dropped(edit func(*submit.Observation), from func() submit.Observation) submit.Observation {
	o := from()
	edit(&o)
	return o
}

// TestDrops: one case for each thing that cannot be repaired. The others of
// the batch go on, in their order.
func TestDrops(t *testing.T) {
	p := masked(t)
	long := strings.Repeat("x/", 10) + "x"
	for name, c := range map[string]struct {
		o     submit.Observation
		field string // that Check names in the finished form; "": it has none
		why   Reason
	}{
		"path missing":      {dropped(func(o *submit.Observation) { o.Target.Path = "" }, file), "target.path", BadPath},
		"path too long":     {dropped(func(o *submit.Observation) { o.Target.Path = "/" + strings.Repeat("a", 4096) }, file), "target.path", BadPath},
		"path not text":     {dropped(func(o *submit.Observation) { o.Target.Path = "/a\x00" }, file), "target.path", BadPath},
		"store missing":     {dropped(func(o *submit.Observation) { o.Target.Store = "" }, store), "target.store", BadStore},
		"store too long":    {dropped(func(o *submit.Observation) { o.Target.Store = strings.Repeat("a", 513) }, store), "target.store", BadStore},
		"store grows":       {dropped(func(o *submit.Observation) { o.Target.Store = long }, store), "target.store", LongStore},
		"leaf":              {dropped(func(o *submit.Observation) { o.ServedChain[0] = []byte("dc01") }, probe), "served_chain", BadLeaf},
		"leaf empty":        {dropped(func(o *submit.Observation) { o.ServedChain[0] = nil }, probe), "served_chain", BadLeaf},
		"kind":              {dropped(func(o *submit.Observation) { o.Target.Kind = submit.KindCloudResource }, store), "target.kind", NotAllowed},
		"kind unknown":      {dropped(func(o *submit.Observation) { o.Target.Kind = "dc01" }, store), "target.kind", NotAllowed},
		"import":            {dropped(func(o *submit.Observation) { o.Method = submit.MethodImport }, store), "method", NotAllowed},
		"adapter on a port": {dropped(func(o *submit.Observation) { o.Method = submit.MethodAdapter }, probe), "method", NotAllowed},
		"probe of a store":  {dropped(func(o *submit.Observation) { o.Method = submit.MethodProbe }, store), "method", NotAllowed},
		"probe of a log":    {dropped(func(o *submit.Observation) { o.Method = submit.MethodProbe }, ctEntry), "method", NotAllowed},
		"ct of a file":      {dropped(func(o *submit.Observation) { o.Method = submit.MethodCT }, file), "method", NotAllowed},
		"adapter evidence":  {dropped(func(o *submit.Observation) { o.Adapter = store().Adapter }, probe), "adapter", NotAllowed},
		"outcome":           {dropped(func(o *submit.Observation) { o.Outcome = "dc01" }, probe), "outcome", NotAllowed},
		"path of a port":    {dropped(func(o *submit.Observation) { o.Target.Path = "/a" }, probe), "target.path", NotAllowed},
		"store of a file":   {dropped(func(o *submit.Observation) { o.Target.Store = "posix" }, file), "target.store", NotAllowed},
		"SNI of a store":    {dropped(func(o *submit.Observation) { o.Target.SNI = "a" }, store), "target.sni", NotAllowed},
		"SNI of a log":      {dropped(func(o *submit.Observation) { o.Target.SNI = "a" }, ctEntry), "target.sni", NotAllowed},
		"chain of a store":  {dropped(func(o *submit.Observation) { o.ServedChain = [][]byte{der} }, store), "served_chain", NotAllowed},
		"chain of a file":   {dropped(func(o *submit.Observation) { o.ServedChain = [][]byte{der} }, file), "served_chain", NotAllowed},
		"provider":          {dropped(func(o *submit.Observation) { o.Target.Provider = "azure" }, store), "target.provider", NotAllowed},
		"resource id":       {dropped(func(o *submit.Observation) { o.Target.ResourceID = "a" }, store), "target.resource_id", NotAllowed},
		"resource type":     {dropped(func(o *submit.Observation) { o.Target.ResourceType = "a" }, store), "target.resource_type", NotAllowed},
		"region":            {dropped(func(o *submit.Observation) { o.Target.Region = "a" }, store), "target.region", NotAllowed},
		"ct source":         {dropped(func(o *submit.Observation) { o.CTEntry.Source = "dc01" }, ctEntry), "ct_entry.source", NotAllowed},
		"log id short":      {dropped(func(o *submit.Observation) { o.CTEntry.LogID = make([]byte, 31) }, ctEntry), "ct_entry.log_id", NotAllowed},
		"log id long":       {dropped(func(o *submit.Observation) { o.CTEntry.LogID = make([]byte, 33) }, ctEntry), "ct_entry.log_id", NotAllowed},
		"source":            {dropped(func(o *submit.Observation) { o.Adapter.Source = "dc01" }, store), "adapter.source", NotAllowed},
		"sha1":              {dropped(func(o *submit.Observation) { o.Adapter.Certificate.SHA1 = strings.ToUpper(sha1Ok) }, store), "adapter.certificate.sha1", NotAllowed},
		"sha256":            {dropped(func(o *submit.Observation) { o.Adapter.File.SHA256 = "dc01" }, file), "adapter.file.sha256", NotAllowed},
		"custody":           {dropped(func(o *submit.Observation) { o.Adapter.Custody.KeyCustody = "dc01" }, file), "adapter.custody.key_custody", NotAllowed},
		"exportable":        {dropped(func(o *submit.Observation) { o.Adapter.Custody.KeyExportable = to(false) }, file), "adapter.custody.key_exportable", NotAllowed},
		"renewal mode":      {dropped(func(o *submit.Observation) { o.Adapter.RenewalMode = "manual" }, store), "adapter.renewal_mode", NotAllowed},
		"bindings":          {dropped(func(o *submit.Observation) { o.Adapter.Bindings = []submit.Binding{{Hostname: "a"}} }, store), "adapter.bindings", NotAllowed},
		"finding":           {dropped(func(o *submit.Observation) { o.Adapter.Findings[0].Code = submit.FindingSecretNotRead }, file), "adapter.findings.code", NotAllowed},
		"finding, time":     {dropped(func(o *submit.Observation) { o.Adapter.Findings[0].NotAfter = to(at) }, file), "adapter.findings.not_after", NotAllowed},
		"finding, id":       {dropped(func(o *submit.Observation) { o.Adapter.Findings[0].CredentialID = "a" }, file), "adapter.findings.credential_id", NotAllowed},
	} {
		first, last := probe(), probe()
		first.Target.Port, last.Target.Port = 1, 2
		out, n := apply(t, p, first, c.o, last)
		if len(out) != 2 || out[0].Target.Port != 1 || out[1].Target.Port != 2 || !maps.Equal(n.Dropped, map[Reason]int{c.why: 1}) || len(n.LeftOut) != 0 {
			t.Errorf("%s: %d left, %v", name, len(out), n)
		}
		// The same fault in an observation that is masked otherwise.
		o := clone(&c.o)
		o.Target.Host = hashedA
		if o.Target.SNI != "" && c.field != "target.sni" {
			o.Target.SNI = hashed
		}
		if o.Target.Path != "" && c.field != "target.path" {
			o.Target.Path = "/p1:" + hashedA[3:]
		}
		var fe *FormError
		if err := p.Check([]submit.Observation{out[0], o}); !errors.As(err, &fe) || fe.Index != 1 || fe.Field != c.field {
			t.Errorf("%s: Check: %v, want %s", name, err, c.field)
		}
		if out, n := apply(t, p, o); len(out) != 0 || c.why == NotAllowed && n.Dropped[NotAllowed] != 1 {
			t.Errorf("%s, masked otherwise: %+v, %v", name, out, n)
		}
	}
}

// TestLogID: an entry from a search service names no log, and is kept.
func TestLogID(t *testing.T) {
	for _, source := range []string{submit.CTSourceCrtSh, submit.CTSourceCertSpotter} {
		o := ctEntry()
		o.CTEntry.Source, o.CTEntry.LogID = source, nil
		out, n := apply(t, masked(t), o)
		if len(out) != 1 || !n.Empty() || !reflect.DeepEqual(out[0].CTEntry, o.CTEntry) {
			t.Errorf("%s: %+v, %v", source, out, n)
		}
	}
}

// TestCipherSuites: each name that Go gives is kept, and the core takes it.
// Anything else is left out, also what only looks like a name.
func TestCipherSuites(t *testing.T) {
	core := regexp.MustCompile(`^TLS_[A-Z0-9_]{3,80}$`)
	suites := slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites())
	if len(suites) < 20 {
		t.Fatalf("%d suites", len(suites))
	}
	for _, c := range suites {
		o := probe()
		o.TLS.CipherSuite = tls.CipherSuiteName(c.ID)
		out, n := apply(t, masked(t), o)
		if len(out) != 1 || !n.Empty() || out[0].TLS.CipherSuite != c.Name || !core.MatchString(c.Name) {
			t.Errorf("%s: %+v, %v", c.Name, out, n)
		}
	}
	for _, name := range []string{"TLS_AES_128_GCM_SHA256ZQWEB01", "TLS_WEB01", "tls_aes_128_gcm_sha256", tls.CipherSuiteName(0xc0ff)} {
		o := probe()
		o.TLS.CipherSuite = name
		out, n := apply(t, masked(t), o)
		if len(out) != 1 || out[0].TLS.CipherSuite != "" || !maps.Equal(n.LeftOut, map[string]int{"tls.cipher_suite": 1}) {
			t.Errorf("%s: %+v, %v", name, out, n)
		}
	}
}

// TestFields: the readable values against the lists that the core shares.
func TestFields(t *testing.T) {
	p, v := masked(t), vectors(t).Fields
	at := func(o *submit.Observation, field string) *string {
		for _, x := range values(o) {
			if x.field == field {
				return x.at
			}
		}
		t.Fatalf("no field %s", field)
		return nil
	}
	seen := map[string]bool{}
	try := func(field, in, want string) {
		t.Helper()
		seen[field] = true
		from := map[bool]func() submit.Observation{true: probe, false: store}[strings.HasPrefix(field, "tls.")]
		if strings.HasPrefix(field, "adapter.file.") {
			from = file
		}
		o := from()
		*at(&o, field) = in
		out, n := apply(t, p, o)
		wantLeft := map[string]int{}
		if _, always := alwaysOut[field]; want == "" && !always {
			wantLeft[field] = 1
		}
		if len(out) != 1 || *at(&out[0], field) != want || !maps.Equal(n.LeftOut, wantLeft) {
			t.Fatalf("%s %q: %+v, %v; want %q", field, in, out, n, want)
		}
		*at(&out[0], field) = in
		var fe *FormError
		if err := p.Check(out); in == want && err != nil || in != want && (!errors.As(err, &fe) || fe.Field != field || strings.Contains(err.Error(), in)) {
			t.Errorf("%s %q: Check: %v", field, in, err)
		}
	}
	for f, all := range v.Kept {
		for _, s := range all {
			try(f, s, s)
		}
	}
	for _, m := range []map[string][]string{v.LeftOut, v.BySender} {
		for f, all := range m {
			for _, s := range all {
				try(f, s, "")
			}
		}
	}
	for f, all := range v.Rewritten {
		for in, want := range all {
			try(f, in, want)
		}
	}
	p1, s1, f1 := probe(), store(), file()
	for _, o := range []*submit.Observation{&p1, &s1, &f1} {
		for _, x := range values(o) {
			if !seen[x.field] || len(v.LeftOut[x.field]) == 0 {
				t.Errorf("no example for %s", x.field)
			}
		}
	}
	// The lists themselves are part of the agreement.
	for f, words := range map[string][]string{"tls.version": tlsVersions, "tls.protocol": tlsProtocols, "tls.plugin": tlsPlugins, "tls.alpn": alpns, "adapter.file.store_type": storeTypes} {
		if !slices.Equal(v.Kept[f], words) {
			t.Errorf("%s: %q, want %q", f, words, v.Kept[f])
		}
	}
}

// TestSigningNamesOfGo: a name that a new Go version adds has to be looked at.
func TestSigningNamesOfGo(t *testing.T) {
	out := []string{"DSA-SHA1", "DSA-SHA256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	n := 0
	for a := x509.SignatureAlgorithm(1); a < 100; a++ {
		s := a.String()
		if _, err := strconv.Atoi(s); err == nil {
			continue
		}
		n++
		if signingNames[s] == "" && !signing.MatchString(s) && !slices.Contains(out, s) {
			t.Errorf("%s has no name for the core and is not known to be left out", s)
		}
	}
	if n < 15 {
		t.Errorf("only %d names", n)
	}
	for from, name := range signingNames {
		if signing.MatchString(from) || !signing.MatchString(name) {
			t.Errorf("%s -> %s", from, name)
		}
	}
}

// TestChain: a chain is cut at the first element behind the leaf that is not
// exactly one DER SEQUENCE.
func TestChain(t *testing.T) {
	p := masked(t)
	for name, c := range map[string][]byte{
		"text": []byte("dc01.example.com"), "empty": {}, "bytes behind": append(slices.Clone(der), "dc01"...), "cut": der[:4],
		"set": {0x31, 3, 2, 1, 1}, "own class": {0xb0, 3, 2, 1, 1}, "not constructed": {0x10, 1, 1}, "long length": {0x30, 0x81, 3, 2, 1, 1}, "open length": {0x30, 0x80, 2, 1, 1, 0, 0},
	} {
		o := probe()
		o.ServedChain = [][]byte{der, der, c, der}
		out, n := apply(t, p, o)
		if len(out) != 1 || len(out[0].ServedChain) != 2 || !maps.Equal(n.LeftOut, map[string]int{"served_chain": 1}) {
			t.Errorf("%s: %+v, %v", name, out, n)
		}
		o = out[0]
		o.ServedChain = [][]byte{der, c}
		if err := p.Check([]submit.Observation{o}); err == nil || !strings.Contains(err.Error(), "served_chain") {
			t.Errorf("%s: Check: %v", name, err)
		}
	}
}

func TestPolicy(t *testing.T) {
	obs := []submit.Observation{probe()}
	var none Policy
	_, _, err := none.Apply(obs)
	if none.Valid() || none.Epoch() != "" || !errors.Is(err, ErrNoPolicy) || !errors.Is(none.Check(obs), ErrNoPolicy) || !errors.Is(none.Check(nil), ErrNoPolicy) {
		t.Errorf("the zero policy: %v", err)
	}
	if p, err := newMetadataOnly(nil, "a"); err == nil || p.Valid() {
		t.Error("no key")
	}
	if p, err := newMetadataOnly(&testKey, ""); err == nil || p.Valid() {
		t.Error("no key id")
	}
	p := masked(t)
	if !p.Valid() || p.Epoch() != "h1:"+vectors(t).KeyID || Full().Epoch() != "full" || p.String() == Full().String() {
		t.Errorf("epochs %q, %q", p.Epoch(), Full().Epoch())
	}
	if err := p.Check(obs); err == nil {
		t.Error("Check accepts a clear host")
	}
	// The policy keeps its own key, and no print shows it.
	k := testKey
	q, _ := newMetadataOnly(&k, "a")
	k = [32]byte{}
	if a, _ := apply(t, q, obs...); a[0].Target.Host != hashed {
		t.Error("the key changed from outside")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "policy", p, "in", struct{ P Policy }{p})
	text := log.String()
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		text += fmt.Sprintf(f, p) + fmt.Sprintf(f, &p) + fmt.Sprintf(f, struct{ p Policy }{p}) + fmt.Sprintf(f, []Policy{p})
	}
	for _, leak := range []string{"0 1 2 3", "00010203", "0x0, 0x1", "\x00\x01\x02", `\x00\x01\x02`, "AAECAw"} {
		if strings.Contains(text, leak) {
			t.Errorf("a print shows the key: %q", text)
		}
	}
	if len(Reasons()) != 6 || hex.EncodeToString(testKey[:2]) != "0001" {
		t.Error(Reasons())
	}
}

func TestCounts(t *testing.T) {
	var c Counts
	if !c.Empty() {
		t.Error("the zero value is not empty")
	}
	c.Add(Counts{Dropped: map[Reason]int{BadHost: 2}, LeftOut: map[string]int{"tls.alpn": 1}})
	c.Add(Counts{Dropped: map[Reason]int{BadHost: 1, BadLeaf: 1}})
	c.Add(Counts{LeftOut: map[string]int{"tls.alpn": 1}})
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "privacy", c)
	for _, want := range []string{"privacy.dropped.bad_host=3", "privacy.dropped.bad_leaf=1", "privacy.left_out.tls.alpn=2"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("%s misses %s", log.String(), want)
		}
	}
	if c.Empty() {
		t.Error("empty")
	}
}
