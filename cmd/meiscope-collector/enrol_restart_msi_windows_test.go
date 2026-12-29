//go:build msi

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

// TestEnrolRestartsTheServiceAndWaits: the installed build enrols against the
// fake core and restarts the service, which then reports the collector id.
func TestEnrolRestartsTheServiceAndWaits(t *testing.T) {
	i := install(t)
	i.prepare()
	must(t, i.Start())
	i.waitFor(svc.Running, 30*time.Second)

	core := enroltest.NewCore(t)
	old := enroltest.Platform
	enroltest.Platform = enrol.Platform{OS: "windows", Arch: "amd64", Package: "msi", Version: platform.Version}
	t.Cleanup(func() { enroltest.Platform = old })

	getenv := func(k string) string {
		switch k {
		case "MEISCOPE_CORE_URL":
			return core.URL
		case "MEISCOPE_CA_BUNDLE":
			return core.CAFile(t.TempDir())
		case envCollectorName:
			return enroltest.Name
		}
		return ""
	}
	deps := defaultEnrolDeps()
	deps.stdin = strings.NewReader("mse1_restart_token\n")
	var out, errb bytes.Buffer
	if err := enrolCmd(context.Background(), []string{"--token-file", "-"}, &out, &errb, getenv, deps); err != nil {
		t.Fatalf("enrol: %v (%s)", err, errb.String())
	}
	if !strings.Contains(out.String(), enroltest.CollectorID) {
		t.Errorf("the output has no collector id: %s", out.String())
	}
	if q, err := i.Query(); err != nil || q.State != svc.Running {
		t.Fatalf("the service is not running: %+v, %v", q, err)
	}

	// The running service reports the same collector id on /status.
	addr := "http://" + platform.DefaultHealthAddr + "/status"
	var st struct {
		Enrolled    bool   `json:"enrolled"`
		CollectorID string `json:"collector_id"`
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		resp, err := client.Get(addr) //nolint:noctx // of this machine
		if err != nil {
			continue
		}
		err = json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if err == nil && st.Enrolled {
			break
		}
	}
	if !st.Enrolled || st.CollectorID != enroltest.CollectorID {
		t.Errorf("/status says %+v, want enrolled collector %s", st, enroltest.CollectorID)
	}
}
