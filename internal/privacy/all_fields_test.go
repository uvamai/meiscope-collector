package privacy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/adapter/fixture"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/submit"

	_ "github.com/uvamai/meiscope-collector/internal/adapter/azure"
	_ "github.com/uvamai/meiscope-collector/internal/adapter/osquery"
)

// rules says for every field of an observation what metadata-only mode does
// with it. A new field has to be added here and to the package.
//
//	hash   hashed
//	fixed  a word or digest that has to fit, else the observation is dropped
//	fits   kept if it fits, else left out
//	omit   always left out
//	refuse the observation is dropped if the field is set
//	plain  a number, a time or yes and no, as it is
//	cert   certificates, as they are
var rules = map[string]string{
	"target.kind": "fixed", "target.host": "hash", "target.port": "plain", "target.sni": "hash", "target.store": "hash", "target.path": "hash",
	"target.provider": "refuse", "target.resource_id": "refuse", "target.resource_type": "refuse", "target.region": "refuse",
	"method": "fixed", "observed_at": "plain", "outcome": "fixed", "origin": "fixed", "served_chain": "cert",
	"tls.version": "fits", "tls.cipher_suite": "fits", "tls.alpn": "fits", "tls.ocsp_stapled": "plain", "tls.protocol": "fits", "tls.plugin": "fits",
	"ct_entry.source": "fixed", "ct_entry.log_id": "fixed", "ct_entry.entry_index": "plain", "ct_entry.timestamp": "plain",
	"adapter.source": "fixed", "adapter.renewal_mode": "refuse",
	"adapter.certificate.sha1": "fixed", "adapter.certificate.serial": "fits", "adapter.certificate.subject": "omit", "adapter.certificate.issuer": "omit",
	"adapter.certificate.common_name": "omit", "adapter.certificate.not_before": "plain", "adapter.certificate.not_after": "plain", "adapter.certificate.ca": "plain",
	"adapter.certificate.self_signed": "plain", "adapter.certificate.key_algorithm": "fits", "adapter.certificate.key_strength": "fits",
	"adapter.certificate.signing_algorithm": "fits", "adapter.certificate.subject_key_id": "fits", "adapter.certificate.authority_key_id": "fits",
	"adapter.file.sha256": "fixed", "adapter.file.size": "plain", "adapter.file.mtime": "plain", "adapter.file.owner": "fits", "adapter.file.permissions": "fits", "adapter.file.store_type": "fits",
	"adapter.custody.key_custody": "fixed", "adapter.custody.key_exportable": "refuse",
	"adapter.findings.code": "fixed", "adapter.findings.not_after": "refuse", "adapter.findings.credential_id": "refuse",
	"adapter.bindings.hostname": "refuse", "adapter.bindings.port": "refuse", "adapter.bindings.resource_id": "refuse",
}

// walk calls do for every field below v that holds a value, and makes what
// leads there.
func walk(v reflect.Value, name string, do func(string, reflect.Value)) {
	switch {
	case v.Type() == reflect.TypeFor[time.Time](), v.Kind() == reflect.Slice && name == "served_chain", v.Type() == reflect.TypeFor[[]byte]():
		do(name, v)
	case v.Kind() == reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		walk(v.Elem(), name, do)
	case v.Kind() == reflect.Slice:
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		walk(v.Index(0), name, do)
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			n, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
			if name != "" {
				n = name + "." + n
			}
			walk(v.Field(i), n, do)
		}
	default:
		do(name, v)
	}
}

// TestEveryField puts a name into every field that can hold one, in every
// kind of observation. It never comes out, and Check never lets it pass.
func TestEveryField(t *testing.T) {
	p := masked(t)
	const private = "dc01.payroll.example"
	leaks := func(b []byte) bool {
		return bytes.Contains(b, []byte(private)) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString([]byte(private))[:20]))
	}
	seen := map[string]bool{}
	walk(reflect.ValueOf(new(submit.Observation)).Elem(), "", func(name string, _ reflect.Value) { seen[name] = true })
	for name := range seen {
		if rules[name] == "" {
			t.Errorf("no rule for the field %s", name)
		}
	}
	for name := range rules {
		if !seen[name] {
			t.Errorf("there is no field %s", name)
		}
	}
	tried := 0
	for name, rule := range rules {
		for _, from := range []func() submit.Observation{probe, ctEntry, store, file} {
			o := from()
			set := false
			walk(reflect.ValueOf(&o).Elem(), "", func(n string, v reflect.Value) {
				if n != name {
					return
				}
				switch v.Interface().(type) {
				case string:
					v.SetString(private)
				case []byte:
					v.SetBytes([]byte(private))
				default:
					return
				}
				set = true
			})
			if !set {
				continue
			}
			tried++
			// walk made every empty part; take away those the field is not in.
			trim(&o, name, from())
			in, err := json.Marshal(o)
			if err != nil || !leaks(in) {
				t.Fatalf("%s: the name was not put in: %s, %v", name, in, err)
			}
			out, n := apply(t, p, o)
			if b, _ := json.Marshal(out); leaks(b) {
				t.Errorf("%s (%s) came out: %s", name, rule, b)
			}
			if b, _ := json.Marshal(n); leaks(b) {
				t.Errorf("%s: the counts hold it: %s", name, b)
			}
			o.Target.Host = map[bool]string{true: o.Target.Host, false: hashedA}[name == "target.host"]
			if err := p.Check([]submit.Observation{o}); err == nil || leaks([]byte(err.Error())) {
				t.Errorf("%s (%s): Check: %v", name, rule, err)
			}
		}
	}
	if tried < 100 {
		t.Errorf("only %d cases", tried)
	}
}

// trim removes the parts of o that neither was has nor the field name is in.
func trim(o *submit.Observation, name string, was submit.Observation) {
	gone := func(part string) bool { return !strings.HasPrefix(name, part+".") }
	if was.TLS == nil && gone("tls") {
		o.TLS = nil
	}
	if was.CTEntry == nil && gone("ct_entry") {
		o.CTEntry = nil
	}
	if was.Adapter == nil && gone("adapter") {
		o.Adapter = nil
		return
	}
	var a submit.AdapterEvidence
	if was.Adapter != nil {
		a = *was.Adapter
	}
	if a.Certificate == nil && gone("adapter.certificate") {
		o.Adapter.Certificate = nil
	}
	if a.File == nil && gone("adapter.file") {
		o.Adapter.File = nil
	}
	if gone("adapter.custody") {
		o.Adapter.Custody = a.Custody
	}
	if gone("adapter.findings") {
		o.Adapter.Findings = a.Findings
	}
	if gone("adapter.bindings") {
		o.Adapter.Bindings = nil
	}
}

// TestDeepCopy: nothing that Apply returns leads to what it was given.
func TestDeepCopy(t *testing.T) {
	var o submit.Observation
	i := 0
	walk(reflect.ValueOf(&o).Elem(), "", func(_ string, v reflect.Value) {
		i++
		switch v.Interface().(type) {
		case string:
			v.SetString("v" + strconv.Itoa(i))
		case []byte:
			v.SetBytes([]byte{byte(i)}) //nolint:gosec // any byte will do
		case [][]byte:
			v.Set(reflect.ValueOf([][]byte{{1}, {2}}))
		case time.Time:
			v.Set(reflect.ValueOf(at))
		case bool:
			v.SetBool(true)
		default:
			v.SetInt(int64(i))
		}
	})
	out, n, err := Full().Apply([]submit.Observation{o})
	if err != nil || !n.Empty() || len(out) != 1 || !reflect.DeepEqual(out[0], o) || Full().Check(out) != nil {
		t.Fatalf("full mode changes an observation: %v, %v\n%+v\n%+v", err, n, out, o)
	}
	var shared func(a, b reflect.Value, at string)
	shared = func(a, b reflect.Value, name string) {
		switch a.Kind() {
		case reflect.Pointer, reflect.Slice:
			if a.IsNil() || a.Pointer() == b.Pointer() {
				t.Errorf("%s: empty or shared", name)
				return
			}
			if a.Kind() == reflect.Pointer {
				shared(a.Elem(), b.Elem(), name)
				return
			}
			for i := range a.Len() {
				shared(a.Index(i), b.Index(i), name)
			}
		case reflect.Struct:
			if a.Type() == reflect.TypeFor[time.Time]() {
				return
			}
			for i := range a.NumField() {
				shared(a.Field(i), b.Field(i), name+"."+a.Type().Field(i).Name)
			}
		default:
		}
	}
	shared(reflect.ValueOf(o), reflect.ValueOf(out[0]), "")
}

type sink struct{ obs []submit.Observation }

func (s *sink) Enqueue(_ context.Context, obs []submit.Observation) error {
	s.obs = append(s.obs, obs...)
	return nil
}

type creds struct{}

func (creds) Get(context.Context, string) (credential.Secret, error) {
	return credential.NewSecret("synthetic"), nil
}

type recorded string

func (r recorded) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "login.microsoftonline.com" {
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Request: req,
			Body: io.NopCloser(strings.NewReader(`{"token_type":"Bearer","expires_in":3599,"access_token":"synthetic"}`)),
		}, nil
	}
	tr, err := fixture.Load(string(r))
	if err != nil {
		return nil, err
	}
	return tr.RoundTrip(req)
}

// TestRecordedSources: what osquery, Fleet and Defender really reported. No
// observation is dropped, and no name of the source comes out.
func TestRecordedSources(t *testing.T) {
	p := masked(t)
	for name, c := range map[string]struct {
		dir string
		cfg adapter.Config
	}{
		"osquery log": {"", adapter.Config{Name: "a", Adapter: "osquery", Settings: map[string]string{"mode": "logsink", "dir": fixture.Dir("osquery", "logsink")}}},
		"fleet": {fixture.Dir("osquery", "fleet"), adapter.Config{Name: "a", Adapter: "osquery", Settings: map[string]string{
			"mode": "fleet", "url": "https://fleet.example.test", "per_page": "2", "rate_per_second": "100",
			"queries": "meiscope_certificates_posix,meiscope_certificates_windows,meiscope_keystores_posix",
		}, Credentials: map[string]string{"api_token": "synthetic"}}},
		"defender": {fixture.Dir("azure", "defender"), adapter.Config{Name: "a", Adapter: "defender_tvm", Settings: map[string]string{
			"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "11111111-2222-3333-4444-666666666666", "page_size": "2",
		}, Credentials: map[string]string{"client_secret": "synthetic"}}},
	} {
		t.Run(name, func(t *testing.T) {
			env := adapter.Env{
				HTTP: &http.Client{Transport: recorded(c.dir)}, Creds: creds{}, Clock: clock.NewFake(at), Log: slog.New(slog.DiscardHandler),
				Features: adapter.Features{LocalStoreV1: true},
			}
			cursors, _ := adapter.LoadCursors("", "full")
			var s sink
			if _, err := adapter.RunOnce(context.Background(), env, c.cfg, cursors, &s); err != nil || len(s.obs) == 0 {
				t.Fatalf("%d observations, %v", len(s.obs), err)
			}
			out, n := apply(t, p, s.obs...)
			if len(out) != len(s.obs) {
				t.Errorf("%d of %d left, %v", len(out), len(s.obs), n)
			}
			b, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range s.obs {
				names := []string{o.Target.Host, o.Target.Path}
				if a := o.Adapter.Certificate; a != nil {
					names = append(names, a.Subject, a.Issuer, a.CommonName)
				}
				for _, x := range names {
					if j, _ := json.Marshal(x); len(x) > 3 && bytes.Contains(b, j[1:len(j)-1]) {
						t.Errorf("%q came out", x)
					}
				}
			}
			t.Logf("%d observations, %v", len(out), n)
		})
	}
}

// TestAdaptersLeaveItToTheGate: an adapter returns what it read. It neither
// hashes nor stores nor signs in to the core itself.
func TestAdaptersLeaveItToTheGate(t *testing.T) {
	files := 0
	err := filepath.WalkDir("../adapter", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, i := range f.Imports {
			if p, _ := strconv.Unquote(i.Path.Value); slices.Contains([]string{"privacy", "hostmask", "buffer", "identity"}, filepath.Base(p)) {
				t.Errorf("%s imports %s", path, p)
			}
		}
		return nil
	})
	if err != nil || files < 10 {
		t.Errorf("%d files, %v", files, err)
	}
}

// TestOriginInMetadataMode: origin "search" on a probe passes the metadata-only
// mode as it is (the same word in both modes); any other value, or search on
// another kind of observation, is refused.
func TestOriginInMetadataMode(t *testing.T) {
	p := masked(t)
	o := probe()
	o.Origin = submit.OriginSearch
	out, _ := apply(t, p, o)
	if len(out) != 1 || out[0].Origin != submit.OriginSearch {
		t.Fatalf("out %+v, want the probe with origin search", out)
	}
	bad := probe()
	bad.Origin = "dc01"
	ct := ctEntry()
	ct.Origin = submit.OriginSearch
	for name, o := range map[string]submit.Observation{"other word": bad, "ct": ct} {
		if out, _ := apply(t, p, o); len(out) != 0 {
			t.Errorf("%s: metadata-only mode let an origin the contract does not allow through: %+v", name, out)
		}
	}
}
