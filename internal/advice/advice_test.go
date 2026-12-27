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
	linux := []string{
		"for the next one run chmod 600 on the file first",
		"(chmod 600)",
		"run chmod 0700 (0700 for the directory, 0600 for its files)",
		"run chmod 700 on it first",
		"run: chmod go-w",
	}
	for _, l := range linux {
		if got := FileRights("linux", l); got != l {
			t.Errorf("linux %q: got %q", l, got)
		}
	}
	if got := FileRights("windows", linux[0]); got != "only administrators and the service may read or change it" {
		t.Errorf("windows: got %q", got)
	}
}
