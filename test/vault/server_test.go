//go:build vaultreal

// Package vaultreal runs the collector's vault reader against a real server
// (design VAULT-1, section 12, "Real servers"). Two ways:
//
//   - MEISCOPE_VAULT_TEST=openbao: the test starts OpenBao itself in Docker
//     (image pinned by digest below), not in dev mode: raft storage, its own
//     TLS CA, init, unseal, AppRole. This is what CI runs (task test:vault).
//   - MEISCOPE_VAULT_TEST=external: a server that is already running, for
//     example HashiCorp Vault on our own machine. MEISCOPE_VAULT_ADDR is its
//     https address, MEISCOPE_VAULT_CA_FILE the CA of its certificate and
//     MEISCOPE_VAULT_ADMIN_TOKEN_FILE a file with a token that may set up
//     mounts, policies and AppRole. The token is read from the file, never
//     printed. Everything the test makes has a random prefix and is removed
//     at the end. Cases that need control of the server (seal, a second
//     node, extra listeners, namespaces) are skipped and say so.
//
// HashiCorp Vault is never run in public CI and its image is never
// republished by us.
package vaultreal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// openBaoImage is OpenBao 2.7.4, the multi-platform index (linux/amd64 and
// linux/arm64), pinned by digest.
const openBaoImage = "openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"

// server is one vault the tests use.
type server struct {
	addr    string // https address of the node the collector uses
	caPEM   string
	admin   string // admin token: never printed
	hc      *http.Client
	openBao bool

	// Only when the test started OpenBao itself.
	name, net string
	unsealKey string
	ca        *testCA
	plainAddr string // a listener without TLS
	oldAddr   string // a listener with an expired certificate
	ipAddr    string // the TLS listener by IP, which its certificate does not name
}

// mode is the value of MEISCOPE_VAULT_TEST, or a skip.
func mode(t *testing.T) string {
	t.Helper()
	m := os.Getenv("MEISCOPE_VAULT_TEST")
	if m != "openbao" && m != "external" {
		t.Skip("set MEISCOPE_VAULT_TEST=openbao (Docker) or external (see the package comment)")
	}
	return m
}

// start gives the server for this run: OpenBao in Docker or the external one.
func start(t *testing.T) *server {
	t.Helper()
	if mode(t) == "external" {
		return external(t)
	}
	return startOpenBao(t)
}

func external(t *testing.T) *server {
	t.Helper()
	addr := os.Getenv("MEISCOPE_VAULT_ADDR")
	if !strings.HasPrefix(addr, "https://") {
		t.Fatal("MEISCOPE_VAULT_ADDR must be an https:// address")
	}
	ca, err := os.ReadFile(os.Getenv("MEISCOPE_VAULT_CA_FILE")) //nolint:gosec // the tester names the file
	if err != nil {
		t.Fatalf("MEISCOPE_VAULT_CA_FILE: %v", err)
	}
	tok, err := os.ReadFile(os.Getenv("MEISCOPE_VAULT_ADMIN_TOKEN_FILE")) //nolint:gosec // the tester names the file
	if err != nil {
		t.Fatalf("MEISCOPE_VAULT_ADMIN_TOKEN_FILE: %v", err) // the path only, never the token
	}
	s := &server{addr: strings.TrimRight(addr, "/"), caPEM: string(ca), admin: strings.TrimSpace(string(tok))}
	s.hc = adminClient(t, s.caPEM)
	return s
}

func adminClient(t *testing.T, caPEM string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		t.Fatal("no certificate in the CA")
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// call is one admin request; ns is a namespace or "". The answer's body is
// decoded into out when it is not nil. Errors name method, path and code only.
func (s *server) call(t *testing.T, addr, ns, method, path string, body, out any) int {
	t.Helper()
	code, err := s.try(addr, ns, method, path, body, out)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (s *server) try(addr, ns, method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, addr+"/v1/"+path, rd)
	if err != nil {
		return 0, err
	}
	if s.admin != "" {
		req.Header.Set("X-Vault-Token", s.admin)
	}
	if ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// docker runs the docker command and fails the test with its output.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput() //nolint:gosec // docker with names the test made
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// testCA makes the certificates of the test servers.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// leaf gives a server certificate for names, valid from notBefore to notAfter.
func (ca *testCA) leaf(t *testing.T, key *ecdsa.PrivateKey, names []string, notBefore, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + ca.pem
}

// startOpenBao starts node 1 with raft storage and three listeners: TLS
// (8200), plain (8300) and TLS with an expired certificate (8400); then
// init and unseal. Removed at the end of the test.
func startOpenBao(t *testing.T) *server {
	t.Helper()
	id := randomHex(4)
	s := &server{openBao: true, name: "meiscope-vt-" + id, net: "meiscope-vt-" + id, ca: newCA(t, "Meiscope Test Vault CA")}
	s.caPEM = s.ca.pem
	docker(t, "network", "create", s.net)
	t.Cleanup(func() {
		for _, n := range []string{s.name + "-1", s.name + "-2"} {
			_ = exec.Command("docker", "rm", "-f", "-v", n).Run() //nolint:gosec // docker with names the test made
		}
		_ = exec.Command("docker", "network", "rm", s.net).Run() //nolint:gosec // docker with names the test made
	})
	port := s.run(t, 1)
	s.addr = "https://localhost:" + port["8200"]
	s.ipAddr = "https://127.0.0.1:" + port["8200"]
	s.plainAddr = "https://localhost:" + port["8300"]
	s.oldAddr = "https://localhost:" + port["8400"]
	s.hc = adminClient(t, s.caPEM)
	s.waitAnswers(t, s.addr)
	var init struct {
		Root string   `json:"root_token"`
		Keys []string `json:"keys_base64"`
	}
	s.call(t, s.addr, "", http.MethodPut, "sys/init", map[string]int{"secret_shares": 1, "secret_threshold": 1}, &init)
	s.admin, s.unsealKey = init.Root, init.Keys[0]
	s.unseal(t, s.addr)
	s.waitHealth(t, s.addr, http.StatusOK)
	return s
}

// run starts node n and returns its published ports.
func (s *server) run(t *testing.T, n int) map[string]string {
	t.Helper()
	node := fmt.Sprintf("%s-%d", s.name, n)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"localhost", node}
	cert := s.ca.leaf(t, key, names, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	old := s.ca.leaf(t, key, names, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
	tlsL := func(addr, cluster, file string) map[string]any {
		l := map[string]any{"address": addr, "tls_cert_file": file, "tls_key_file": "/tmp/t/key.pem"}
		if cluster != "" {
			l["cluster_address"] = cluster
		}
		return map[string]any{"tcp": l}
	}
	cfg, err := json.Marshal(map[string]any{
		"storage":       map[string]any{"raft": map[string]any{"path": "/tmp/data", "node_id": fmt.Sprintf("n%d", n)}},
		"disable_mlock": true, "ui": false,
		"listener": []any{
			tlsL("0.0.0.0:8200", "0.0.0.0:8201", "/tmp/t/cert.pem"),
			map[string]any{"tcp": map[string]any{"address": "0.0.0.0:8300", "cluster_address": "0.0.0.0:8301", "tls_disable": true}},
			tlsL("0.0.0.0:8400", "0.0.0.0:8401", "/tmp/t/old.pem"),
		},
		"api_addr":     "https://" + node + ":8200",
		"cluster_addr": "https://" + node + ":8201",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Throwaway test certificates and key go in by environment, so that no
	// host folder is mounted.
	script := `mkdir -p /tmp/data /tmp/t && printf '%s' "$VT_CFG" >/tmp/t/c.json && printf '%s' "$VT_CERT" >/tmp/t/cert.pem && ` +
		`printf '%s' "$VT_OLD" >/tmp/t/old.pem && printf '%s' "$VT_KEY" >/tmp/t/key.pem && exec bao server -config=/tmp/t/c.json`
	docker(t, "run", "-d", "--name", node, "--network", s.net, "--memory", "256m",
		"-p", "127.0.0.1::8200", "-p", "127.0.0.1::8300", "-p", "127.0.0.1::8400",
		"-e", "SKIP_SETCAP=1", "-e", "SKIP_CHOWN=1",
		"-e", "VT_CFG="+string(cfg), "-e", "VT_CERT="+cert, "-e", "VT_OLD="+old, "-e", "VT_KEY="+keyPEM,
		"--entrypoint", "/bin/sh", openBaoImage, "-c", script)
	ports := map[string]string{}
	for _, p := range []string{"8200", "8300", "8400"} {
		out := docker(t, "port", node, p+"/tcp")
		line := strings.SplitN(out, "\n", 2)[0]
		ports[p] = line[strings.LastIndex(line, ":")+1:]
	}
	return ports
}

func (s *server) waitAnswers(t *testing.T, addr string) {
	t.Helper()
	for range 60 {
		if c, err := s.try(addr, "", http.MethodGet, "sys/seal-status", nil, nil); err == nil && c == http.StatusOK {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("%s does not answer; docker logs:\n%s", addr, s.logs())
}

func (s *server) logs() string {
	out, _ := exec.Command("docker", "logs", "--tail", "30", s.name+"-1").CombinedOutput() //nolint:gosec // docker with names the test made
	return string(out)
}

// waitHealth waits until plain sys/health gives want (200 active, 429 standby, 503 sealed).
func (s *server) waitHealth(t *testing.T, addr string, want int) {
	t.Helper()
	for range 90 {
		if c, _ := s.try(addr, "", http.MethodGet, "sys/health", nil, nil); c == want {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("%s: sys/health never gave %d", addr, want)
}

func (s *server) unseal(t *testing.T, addr string) {
	t.Helper()
	s.call(t, addr, "", http.MethodPut, "sys/unseal", map[string]string{"key": s.unsealKey}, nil)
}
