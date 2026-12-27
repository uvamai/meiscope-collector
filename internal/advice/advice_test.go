package advice

import "testing"

func TestRestart(t *testing.T) {
	if got := Restart("linux"); got != "systemctl restart meiscope-collector" {
		t.Errorf("linux: got %q, want %q", got, "systemctl restart meiscope-collector")
	}
	if got := Restart("windows"); got != "restart the service MeiscopeCollector" {
		t.Errorf("windows: got %q, want %q", got, "restart the service MeiscopeCollector")
	}
}

func TestElevate(t *testing.T) {
	if got := Elevate("linux"); got != "with sudo" {
		t.Errorf("linux: got %q, want %q", got, "with sudo")
	}
	if got := Elevate("windows"); got != "in a PowerShell window opened as administrator" {
		t.Errorf("windows: got %q, want %q", got, "in a PowerShell window opened as administrator")
	}
}

func TestFileRights(t *testing.T) {
	const linux = "run chmod 700 on it first"
	if got := FileRights("linux", linux); got != linux {
		t.Errorf("linux: got %q", got)
	}
	if got := FileRights("windows", linux); got != "only administrators and the service may read or change it" {
		t.Errorf("windows: got %q", got)
	}
}
