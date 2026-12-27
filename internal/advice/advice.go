// Package advice holds the wording of the advice the collector gives its
// reader. Each function takes goos, the system the program runs on, and
// returns the wording that fits it: on Linux the wording the program always
// used, on Windows the wording that fits a Windows host.
package advice

// Restart returns how to restart the collector.
func Restart(goos string) string {
	if goos == "windows" {
		return "restart the service MeiscopeCollector"
	}
	return "systemctl restart meiscope-collector"
}

// Elevate returns how to run a command with the rights it needs: the words
// that follow "run the command".
func Elevate(goos string) string {
	if goos == "windows" {
		return "in a PowerShell window opened as administrator"
	}
	return "with sudo"
}

// FileRights returns how to fix the rights of a file or directory. linux is
// the wording the program uses on Linux; on Windows a single sentence says
// what the rights must be.
func FileRights(goos, linux string) string {
	if goos == "windows" {
		return "only administrators and the service may read or change it"
	}
	return linux
}
