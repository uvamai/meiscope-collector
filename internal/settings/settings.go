// Package settings reads the settings file of a collector that was installed on
// Windows. No service manager reads it there, so the program does, for the
// service and for each command. The environment of the process gives no settings:
// a variable of the machine must not lead the collector elsewhere.
package settings

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/envfile"
)

// File is the name of the settings file.
const File = "collector.env"

// Template is the settings file of a new installation. It sets nothing.
const Template = "# Settings of the Meiscope collector, one in a line: NAME=value\r\n" +
	"# A path goes between two ' characters.\r\n" +
	"# Only administrators may be able to change this file. After a change, restart\r\n" +
	"# the service MeiscopeCollector.\r\n" +
	"#\r\n" +
	"#MEISCOPE_PROXY_URL=http://proxy.example:3128\r\n" +
	"#MEISCOPE_INTERNAL_ALLOW=\r\n" +
	"#MEISCOPE_INTERNAL_DENY=\r\n"

// What a setting may do. A text that is not one of these says why the setting is
// refused.
const (
	allowed   = ""
	localPath = "path" // the file is checked by who opens it
)

const (
	fixedPlace  = "the installed collector keeps this in its own folder, whose rights it knows; remove the line"
	fromTheCore = "the installed collector takes its scopes from the core only; remove the line"
	noReceiver  = "the installed collector has no log-push receiver; remove the line"
	oneProxy    = "use MEISCOPE_PROXY_URL, and MEISCOPE_NO_PROXY for hosts that are called directly"
)

// list says for each setting of the collector what it may do here.
var list = map[string]string{
	"MEISCOPE_BUFFER_KEY_REF":         allowed,
	"MEISCOPE_COLLECTOR_NAME":         allowed,
	"MEISCOPE_CORE_URL":               allowed,
	"MEISCOPE_CT_CERTSPOTTER":         allowed,
	"MEISCOPE_CT_CERTSPOTTER_URL":     allowed,
	"MEISCOPE_CT_CONTACT":             allowed,
	"MEISCOPE_CT_CRTSH_FALLBACK":      allowed,
	"MEISCOPE_CT_CRTSH_URL":           allowed,
	"MEISCOPE_CT_DOMAINS":             allowed,
	"MEISCOPE_CT_INTERVAL":            allowed,
	"MEISCOPE_CT_LOGS":                allowed,
	"MEISCOPE_CT_MAX_ENTRIES_PER_LOG": allowed,
	"MEISCOPE_HEALTH_ADDR":            allowed,
	"MEISCOPE_INTERNAL_ALLOW":         allowed,
	"MEISCOPE_INTERNAL_DENY":          allowed,
	"MEISCOPE_LOG_FORMAT":             allowed,
	"MEISCOPE_LOG_LEVEL":              allowed,
	"MEISCOPE_NETWORK_SEARCH":         allowed,
	"MEISCOPE_NO_PROXY":               allowed,
	"MEISCOPE_OWN_ADDRESSES":          allowed,
	"MEISCOPE_PRIVACY_MODE":           allowed,
	"MEISCOPE_PROXY_CREDENTIAL":       allowed,
	"MEISCOPE_PROXY_URL":              allowed,
	"MEISCOPE_SCOPE_REFRESH":          allowed,
	"MEISCOPE_STATUS_REMOTE":          allowed,

	"MEISCOPE_CA_BUNDLE":           localPath,
	"MEISCOPE_CREDENTIAL_FILE":     localPath,
	"MEISCOPE_CREDENTIAL_KEY_FILE": localPath,

	"MEISCOPE_ADAPTER_STATE_FILE": fixedPlace,
	"MEISCOPE_BUFFER_DIR":         fixedPlace,
	"MEISCOPE_CT_STATE_FILE":      fixedPlace,
	"MEISCOPE_SCOPE_STATE_FILE":   fixedPlace,
	"MEISCOPE_STATE_DIR":          fixedPlace,

	"MEISCOPE_SCOPE_FILE": fromTheCore,
	"MEISCOPE_SCOPE_KEYS": fromTheCore,

	"MEISCOPE_RECEIVER_ADDR":            noReceiver,
	"MEISCOPE_RECEIVER_DIR":             noReceiver,
	"MEISCOPE_RECEIVER_ENABLED":         noReceiver,
	"MEISCOPE_RECEIVER_MAX_SPOOL_BYTES": noReceiver,
	"MEISCOPE_RECEIVER_RATE":            noReceiver,
	"MEISCOPE_RECEIVER_TOKEN_REF":       noReceiver,

	"HTTPS_PROXY": oneProxy, "HTTP_PROXY": oneProxy, "NO_PROXY": oneProxy,
	"https_proxy": oneProxy, "http_proxy": oneProxy, "no_proxy": oneProxy,
}

// Names returns the names in the list, in order.
func Names() []string { return slices.Sorted(maps.Keys(list)) }

// Parse reads a settings file and returns what takes the place of os.Getenv. An
// error names the line or the setting, never a value.
func Parse(r io.Reader) (func(name string) string, error) {
	set, err := envfile.Parse(r, func(name string) bool { _, ok := list[name]; return ok })
	if err != nil {
		return nil, err
	}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		switch may := list[name]; may {
		case allowed:
		case localPath:
			if !onThisMachine(set[name]) {
				return nil, fmt.Errorf(`%s: must be a full path on a drive of this machine, such as 'C:\folder\file'`, name)
			}
		default:
			return nil, fmt.Errorf("%s: %w", name, errors.New(may))
		}
	}
	return func(name string) string { return set[name] }, nil
}

// onThisMachine reports whether p is empty or a full path with a drive letter,
// without a stream or a detour. The program is also tested where path/filepath
// does not know drives.
func onThisMachine(p string) bool {
	if p == "" {
		return true
	}
	if len(p) < 4 || p[1:3] != `:\` || (p[0]|0x20) < 'a' || (p[0]|0x20) > 'z' || strings.ContainsAny(p[2:], ":/") {
		return false
	}
	rest := strings.ReplaceAll(p[2:], `\`, "/")
	return path.Clean(rest) == rest
}

// NotUsed returns what to tell somebody about the settings that environ, as from
// os.Environ, has a value for: none of them is used, and somebody may believe that
// they are. The texts name them, never a value.
func NotUsed(environ []string) []string {
	var forFile, proxy, never []string
	for _, kv := range environ {
		name, value, _ := strings.Cut(kv, "=")
		name = strings.ToUpper(name) // Windows does not tell them apart
		may, ok := list[name]
		switch {
		case !ok || value == "":
		case may == allowed, may == localPath:
			forFile = append(forFile, name)
		case may == oneProxy:
			proxy = append(proxy, name)
		default:
			never = append(never, name)
		}
	}
	var texts []string
	for _, t := range []struct {
		names []string
		text  string
	}{
		{forFile, "write them into the settings file"},
		{proxy, "in the settings file " + oneProxy},
		{never, "an installed collector does not have them"},
	} {
		if len(t.names) > 0 {
			slices.Sort(t.names)
			texts = append(texts, "these settings of the environment are not used: "+strings.Join(slices.Compact(t.names), ", ")+"; "+t.text)
		}
	}
	return texts
}
