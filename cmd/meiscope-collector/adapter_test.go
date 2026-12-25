package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

type staticCreds map[string]string

func (s staticCreds) Get(_ context.Context, ref string) (credential.Secret, error) {
	v, ok := s[ref]
	if !ok {
		return credential.Secret{}, credential.ErrNotFound
	}
	return credential.NewSecret(v), nil
}

func adapterTestDeps(creds staticCreds) adapterDeps {
	return adapterDeps{
		clk:   clock.NewFake(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)),
		creds: func(func(string) string) (credential.Source, error) { return creds, nil },
	}
}

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func repoFile(elem ...string) string {
	return filepath.Join(append([]string{"..", ".."}, elem...)...)
}

// writeConfig writes an adapter configuration for the recorded Linux direct output.
func writeConfig(t *testing.T) string {
	t.Helper()
	files := []string{
		repoFile("testdata", "adapters", "osquery", "direct", "direct-meiscope_certificates_posix.json"),
		repoFile("testdata", "adapters", "osquery", "direct", "direct-meiscope_keystores_posix.json"),
		repoFile("testdata", "adapters", "osquery", "direct", "direct-meiscope_keystore_counts_posix.json"),
	}
	cfg := []adapter.Config{{
		Name: "osq", Adapter: "osquery",
		Settings: map[string]string{"mode": "direct", "host": "app01.example.test", "files": strings.Join(files, ",")},
	}}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(t.TempDir(), "adapters.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdapterList(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"adapter", "list"}, &out, &errb, envOf(nil))
	if code != 0 || !strings.Contains(out.String(), "osquery") || !strings.Contains(out.String(), "credential: api_token") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	for _, args := range [][]string{{"adapter"}, {"adapter", "nope"}, {"adapter", "run"}, {"adapter", "run", "--config", "/missing.json"}} {
		out.Reset()
		errb.Reset()
		if code := run(context.Background(), args, &out, &errb, envOf(nil)); code == 0 {
			t.Errorf("%v: exit 0", args)
		}
	}
	out.Reset()
	if code := run(context.Background(), []string{"adapter", "help"}, &out, &errb, envOf(nil)); code != 0 || !strings.Contains(out.String(), "run --config") {
		t.Fatalf("help: %d", code)
	}
}

func TestAdapterRunDryRunWritesValidBatch(t *testing.T) {
	var out, errb bytes.Buffer
	err := adapterCmd(context.Background(), []string{"run", "--config", writeConfig(t)}, &out, &errb, envOf(map[string]string{"MEISCOPE_LOG_FORMAT": "text", "MEISCOPE_FEATURE_LOCAL_STORE_V1": "true"}), adapterTestDeps(nil))
	if err != nil {
		t.Fatalf("%v\n%s", err, errb.String())
	}
	spec, err := submittest.LoadSpec(submittest.ProposedSpecPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Validate("ObservationBatch", out.Bytes()); err != nil {
		t.Fatalf("dry-run output is not a valid batch: %v", err)
	}
	if !strings.Contains(errb.String(), "MEISCOPE_CORE_URL is not set") {
		t.Fatalf("no dry-run warning: %s", errb.String())
	}
}

func TestLoadAdapterConfigs(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "c.json")
		_ = os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	good := `[{"name":"a","adapter":"osquery","settings":{"mode":"logsink","dir":"/var/log/osquery"}},{"name":"b","adapter":"osquery","settings":{"mode":"logsink","dir":"/var/log/osquery"}}]`
	if got, err := loadAdapterConfigs(write(good), []string{"b"}); err != nil || len(got) != 1 || got[0].Name != "b" {
		t.Fatalf("%v %v", got, err)
	}
	for name, doc := range map[string]string{ //nolint:gosec // test-only, synthetic value
		"not an array": `{}`,
		"duplicate":    `[{"name":"a","adapter":"x"},{"name":"a","adapter":"x"}]`,
		"secret":       `[{"name":"a","adapter":"x","settings":{"api_token":"abcdef123456"}}]`,
	} {
		if _, err := loadAdapterConfigs(write(doc), nil); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "abcdef123456") {
			t.Errorf("%s: value in error: %v", name, err)
		}
	}
	if _, err := loadAdapterConfigs(write(good), []string{"zzz"}); err == nil {
		t.Error("unknown instance accepted")
	}
}

// TestFixturesHoldNoSecrets is the credential leak test (WP1.1): no
// fixture, pack or configuration example under the adapter test data
// contains key material or tokens.
func TestFixturesHoldNoSecrets(t *testing.T) {
	roots := []string{repoFile("testdata", "adapters"), repoFile("packs")}
	n := 0
	for _, root := range roots {
		err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			b, err := os.ReadFile(filepath.Clean(p)) //nolint:gosec // test walks the repository fixtures
			if err != nil {
				return err
			}
			n++
			if hits := adapter.FindSecrets(b); len(hits) > 0 {
				t.Errorf("%s matches secret patterns %v", p, hits)
			}
			if bytes.Contains(b, []byte("-----BEGIN")) {
				t.Errorf("%s contains PEM armour", p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 15 {
		t.Fatalf("only %d files scanned; paths wrong?", n)
	}
}
