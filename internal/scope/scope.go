// Package scope verifies the scan scopes the core sends to the collector.
//
// A scope says exactly which endpoints may be probed (an explicit list of
// host or IP address, port and protocol: Meiscope probes only the endpoints
// you list; there are no ranges and no "all ports"), how (the
// ScanPolicy: rates, windows, deny-list, canary) and who authorised it. The
// core signs it with its Ed25519 job-signing key; the collector refuses any
// scope that is unsigned, signed by another key, expired, not yet valid, or
// missing its authorisation record. Nothing in a scope is trusted before Verify.
package scope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Verification errors.
var (
	ErrUnsigned     = errors.New("scope: no signature")
	ErrBadSignature = errors.New("scope: signature does not verify with the core's key")
	ErrExpired      = errors.New("scope: expired")
	ErrNotYetValid  = errors.New("scope: not yet valid")
	ErrInvalid      = errors.New("scope: invalid")
	ErrUnknownKey   = errors.New("scope: signed with a key that is not pinned")
)

// Signed is a scope as it travels: the exact payload bytes the core signed,
// and the signature over them. Verifying the bytes received (not a
// re-encoding) means no JSON canonicalisation is needed on either side.
type Signed struct {
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"`
	KeyID     string          `json:"key_id,omitempty"`
}

// Scope is what the core authorised.
type Scope struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	// Version increases every time the core changes the scope; the
	// collector refuses an older or replayed version (Tracker).
	Version int64 `json:"version"`
	// Targets are the endpoints to probe, each exactly once per scan. A
	// person adds them (from the scope file, CT names, AD CS, osquery/Fleet
	// bindings, appliance adapters or a CMDB/CSV import) and the core signs.
	Targets []Target `json:"targets"`
	// Domains, when set, bound every target host name and every SNI name in
	// NamesByIP: each must equal a domain or lie below one.
	Domains       []string      `json:"domains,omitempty"`
	Policy        ScanPolicy    `json:"scan_policy"`
	Authorisation Authorisation `json:"authorisation"`
	NotBefore     time.Time     `json:"not_before"`
	NotAfter      time.Time     `json:"not_after"`
	// RescanIntervalSeconds is how often the whole scope is scanned again;
	// 0 means DefaultRescanInterval.
	RescanIntervalSeconds int `json:"rescan_interval_seconds,omitempty"`
	// NamesByIP lists, per IP address target, the host names known for it
	// (from the scope, CT and the CMDB). Each name is sent as its own SNI on
	// that target; it never adds an endpoint.
	NamesByIP map[string][]string `json:"names_by_ip,omitempty"`
	// Search, when set, is the address-range form of the scope: ranges and a
	// port list instead of explicit targets. A scope carries either Targets or
	// a Search, never both. A search order is checked and still refused (see
	// ErrSearchNotSupported).
	Search *Search `json:"search,omitempty"`

	// Reserved: address ranges and port lists are not supported in v1. A
	// scope that carries them is refused (a later version may add range
	// discovery under its own design review).
	ReservedCIDRs json.RawMessage `json:"cidrs,omitempty"`
	ReservedHosts json.RawMessage `json:"hosts,omitempty"`
	ReservedPorts json.RawMessage `json:"ports,omitempty"`
}

// Target is one listed endpoint.
type Target struct {
	// Host is a DNS name or an IP address (no ranges, no wildcards).
	Host string `json:"host"`
	Port int    `json:"port"`
	// Protocol is the hint for how TLS starts; empty picks by port.
	Protocol string `json:"protocol,omitempty"`
}

// Protocol hints (Target.Protocol).
const (
	ProtocolTLS          = "tls" // implicit TLS: HTTPS, LDAPS, SMTPS, IMAPS, POP3S, ...
	ProtocolSMTPStartTLS = "smtp-starttls"
	ProtocolIMAPStartTLS = "imap-starttls"
	ProtocolPOP3StartTLS = "pop3-starttls"
	ProtocolLDAPStartTLS = "ldap-starttls"
	ProtocolRDP          = "rdp"
	ProtocolPostgres     = "postgres"
	ProtocolMySQL        = "mysql"
	ProtocolMSSQL        = "mssql"
)

// Protocols are the hints a target may carry.
var Protocols = []string{
	ProtocolTLS, ProtocolSMTPStartTLS, ProtocolIMAPStartTLS, ProtocolPOP3StartTLS,
	ProtocolLDAPStartTLS, ProtocolRDP, ProtocolPostgres, ProtocolMySQL, ProtocolMSSQL,
}

// Authorisation records who allowed the scan (printed on every report).
type Authorisation struct {
	By       string    `json:"by"`
	At       time.Time `json:"at"`
	Document string    `json:"document"`
}

// ScanPolicy is the scope's rate and safety settings.
type ScanPolicy struct {
	// Deny lists hosts (exact names or DNS suffixes), IP addresses and CIDRs
	// never probed, even when Targets list them or a name resolves into them.
	Deny []string `json:"deny"`
	// RatePer24 is new connections per second to any one /24 (IPv4) or /64
	// (IPv6).
	RatePer24 float64 `json:"rate_per_24"`
	// Burst is the token-bucket burst per /24; at least 1.
	Burst int `json:"burst"`
	// ConnectTimeoutSeconds bounds each connection attempt.
	ConnectTimeoutSeconds int `json:"connect_timeout_seconds"`
	// Windows are the UTC times scanning may run; empty means any time.
	Windows []Window `json:"windows"`
	// CanaryPercent of targets run first on a new scope (default 1); the rest
	// wait until the canary finishes cleanly.
	CanaryPercent float64 `json:"canary_percent"`
	// DryRun lists the targets without connecting to any of them.
	DryRun bool `json:"dry_run"`
}

// Window is a daily UTC time range [Start, End), "HH:MM". End before Start
// wraps past midnight.
type Window struct {
	Days  []time.Weekday `json:"days"` // empty means every day
	Start string         `json:"start"`
	End   string         `json:"end"`
}

// Limits the collector enforces whatever a scope asks for.
const (
	MaxRatePer24          = 10.0
	MaxBurst              = 10
	MaxConnectTimeout     = 15
	DefaultConnectTimeout = 5
	DefaultCanaryPercent  = 1.0
	MaxTargets            = 20000
	MinRescanInterval     = 60
	MaxRescanInterval     = 7 * 24 * 3600
	DefaultRescanInterval = 24 * 3600
	MaxNamesPerIP         = 64
	MaxActiveKeys         = 2
)

// Verify checks sig against the core's public key and validity at now, then
// decodes and validates the scope. Only a scope returned by Verify may be run.
func Verify(s Signed, coreKey ed25519.PublicKey, now time.Time) (*Scope, error) {
	if len(s.Signature) == 0 || len(s.Payload) == 0 {
		return nil, ErrUnsigned
	}
	if len(coreKey) != ed25519.PublicKeySize || !ed25519.Verify(coreKey, s.Payload, s.Signature) {
		return nil, ErrBadSignature
	}
	var sc Scope
	dec := json.NewDecoder(bytes.NewReader(s.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, decodeError(err))
	}
	if now.Before(sc.NotBefore) {
		return nil, ErrNotYetValid
	}
	if !now.Before(sc.NotAfter) {
		return nil, ErrExpired
	}
	if err := sc.validate(); err != nil {
		return nil, err
	}
	return &sc, nil
}

// invalidError is an ErrInvalid that says what is wrong.
type invalidError struct {
	format string // constant
	a      []any
}

func (e *invalidError) Error() string {
	return ErrInvalid.Error() + ": " + fmt.Sprintf(e.format, e.a...)
}

func (e *invalidError) Unwrap() error { return ErrInvalid }

// bad is an ErrInvalid with the reason filled in; it holds no entry content
// or path, and NoName hides anything that is not a number.
func bad(format string, a ...any) error {
	return &invalidError{format, a}
}

// decodeError is a decode failure without the value it failed on, so a
// malformed order never puts an address, a port or a name into a log. A type
// error names only the field and the type it expected, never a names_by_ip
// key below it (which may be an address or a name); a time that cannot be
// parsed and an unknown field name no content at all, so an unknown field
// whose name is an address does not put the address into the log.
func decodeError(err error) error {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		if te.Struct != "" || te.Field != "" {
			field := te.Field
			if field == "names_by_ip" || strings.HasPrefix(field, "names_by_ip.") {
				field = "names_by_ip"
			}
			return fmt.Errorf("field %s.%s is not a %s", te.Struct, field, te.Type)
		}
		return fmt.Errorf("a value is not a %s", te.Type)
	}
	var pe *time.ParseError
	if errors.As(err, &pe) {
		return errors.New("a time is not in RFC 3339 form")
	}
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return errors.New("unknown field")
	}
	return err
}

// NoName is Error for a log that must hold no name of a target: only numbers
// are filled in.
func (e *invalidError) NoName() string {
	a := slices.Clone(e.a)
	for i, v := range a {
		switch v.(type) {
		case int, float64:
		default:
			a[i] = "[hidden]"
		}
	}
	return ErrInvalid.Error() + ": " + fmt.Sprintf(e.format, a...)
}

func (sc *Scope) validate() error {
	if sc.ID == "" || sc.TenantID == "" {
		return bad("id and tenant_id are required")
	}
	if sc.Version < 1 {
		return bad("version must be at least 1")
	}
	switch {
	case sc.RescanIntervalSeconds == 0:
		sc.RescanIntervalSeconds = DefaultRescanInterval
	case sc.RescanIntervalSeconds < MinRescanInterval || sc.RescanIntervalSeconds > MaxRescanInterval:
		return bad("rescan_interval_seconds must be %d..%d", MinRescanInterval, MaxRescanInterval)
	}
	if strings.TrimSpace(sc.Authorisation.By) == "" || sc.Authorisation.At.IsZero() || strings.TrimSpace(sc.Authorisation.Document) == "" {
		return bad("authorisation (by, at, document) is required")
	}
	if len(sc.ReservedCIDRs) > 0 || len(sc.ReservedHosts) > 0 || len(sc.ReservedPorts) > 0 {
		return bad("cidrs, hosts and ports are not supported in v1; list explicit targets")
	}
	if sc.Search != nil {
		return validateSearch(sc)
	}
	domains, err := normaliseDomains(sc.Domains)
	if err != nil {
		return bad("%v", err)
	}
	if len(sc.Targets) == 0 {
		return bad("no targets")
	}
	if len(sc.Targets) > MaxTargets {
		return bad("more than %d targets", MaxTargets)
	}
	ipTargets := map[netip.Addr]int{} // the number of the first target with it
	seen := map[Target]int{}
	for i := range sc.Targets {
		t := &sc.Targets[i]
		h := strings.ToLower(strings.TrimSpace(t.Host))
		if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			h = a.Unmap().String()
			if _, ok := ipTargets[a.Unmap()]; !ok {
				ipTargets[a.Unmap()] = i
			}
		} else {
			if !validName(h) {
				return bad("target %d: host %q is not a single DNS name or IP address", i, t.Host)
			}
			if len(domains) > 0 && !underDomains(h, domains) {
				return bad("target %d: host %q is outside the scope's domains", i, t.Host)
			}
		}
		t.Host = h
		if t.Port < 1 || t.Port > 65535 {
			return bad("target %d: port %d out of range", i, t.Port)
		}
		if t.Protocol != "" && !contains(Protocols, t.Protocol) {
			return bad("target %d: unknown protocol %q", i, t.Protocol)
		}
		k := Target{Host: t.Host, Port: t.Port}
		if first, ok := seen[k]; ok {
			return bad("target %d: %s:%d is listed twice, first as target %d", i, t.Host, t.Port, first)
		}
		seen[k] = i
	}
	// In a fixed order, so that a scope with two mistakes is always refused for
	// the same one. A key that names no target has only its place in that order.
	for i, ip := range slices.Sorted(maps.Keys(sc.NamesByIP)) {
		names := sc.NamesByIP[ip]
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return bad("names_by_ip key %d in sorted order is not an IP address", i)
		}
		target, ok := ipTargets[a.Unmap()]
		if !ok {
			return bad("names_by_ip key %d in sorted order is not a listed target", i)
		}
		if len(names) == 0 || len(names) > MaxNamesPerIP {
			return bad("names_by_ip of target %d (%s): 1..%d names", target, a, MaxNamesPerIP)
		}
		for n, name := range names {
			if !validName(name) {
				return bad("names_by_ip of target %d (%s): name %d: %q is invalid (wildcards and IP literals are refused)", target, a, n, name)
			}
			if len(domains) > 0 && !underDomains(strings.ToLower(name), domains) {
				return bad("names_by_ip of target %d (%s): name %d: %q is outside the scope's domains", target, a, n, name)
			}
		}
	}
	if err := sc.validateDeny(); err != nil {
		return err
	}
	return sc.validateScanPolicy()
}

// validateDeny checks every Policy.Deny entry is one the runner understands;
// one unparseable entry refuses the whole scope, so an exclusion is never
// silently dropped.
func (sc *Scope) validateDeny() error {
	for i, e := range sc.Policy.Deny {
		if err := checkDenyEntry(e); err != nil {
			return bad("deny entry %d: %v", i, err)
		}
	}
	return nil
}

// validateScanPolicy checks the rate, burst, timeout, canary and window
// settings and applies their defaults.
func (sc *Scope) validateScanPolicy() error {
	p := &sc.Policy
	if p.RatePer24 <= 0 || p.RatePer24 > MaxRatePer24 {
		return bad("rate_per_24 must be in (0, %v]", MaxRatePer24)
	}
	if p.Burst < 1 || p.Burst > MaxBurst {
		return bad("burst must be 1..%d", MaxBurst)
	}
	switch {
	case p.ConnectTimeoutSeconds == 0:
		p.ConnectTimeoutSeconds = DefaultConnectTimeout
	case p.ConnectTimeoutSeconds < 1 || p.ConnectTimeoutSeconds > MaxConnectTimeout:
		return bad("connect_timeout_seconds must be 1..%d", MaxConnectTimeout)
	}
	if p.CanaryPercent == 0 {
		p.CanaryPercent = DefaultCanaryPercent
	}
	if p.CanaryPercent < 0 || p.CanaryPercent > 100 {
		return bad("canary_percent must be 0..100")
	}
	for _, w := range p.Windows {
		if _, err := parseHHMM(w.Start); err != nil {
			return bad("window start %q", w.Start)
		}
		if _, err := parseHHMM(w.End); err != nil {
			return bad("window end %q", w.End)
		}
	}
	return nil
}

// InWindow reports whether t falls in one of the windows (true when there
// are none).
func (p ScanPolicy) InWindow(t time.Time) bool {
	if len(p.Windows) == 0 {
		return true
	}
	t = t.UTC()
	mins := t.Hour()*60 + t.Minute()
	for _, w := range p.Windows {
		start, _ := parseHHMM(w.Start)
		end, _ := parseHHMM(w.End)
		day := t.Weekday()
		inRange := false
		switch {
		case start < end:
			inRange = mins >= start && mins < end
		case start > end: // wraps midnight: the part after midnight belongs to the previous day
			if mins >= start {
				inRange = true
			} else if mins < end {
				inRange = true
				day = (day + 6) % 7
			}
		}
		if inRange && (len(w.Days) == 0 || containsDay(w.Days, day)) {
			return true
		}
	}
	return false
}

// normaliseDomains lower-cases domains and refuses anything that is not a
// DNS name (wildcards and IP literals included).
func normaliseDomains(ds []string) ([]string, error) {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		d = strings.ToLower(strings.TrimSpace(d))
		if !validName(d) {
			return nil, fmt.Errorf("domain %q is not a DNS name", d)
		}
		out = append(out, d)
	}
	return out, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// underDomains reports whether n equals one of domains or is below one.
func underDomains(n string, domains []string) bool {
	for _, d := range domains {
		if n == d || strings.HasSuffix(n, "."+d) {
			return true
		}
	}
	return false
}

// validName accepts a DNS name: labels of letters, digits, '-' and '_',
// 1..63 bytes each, 253 bytes in all. Wildcards and IP literals are refused,
// so SNI expansion can only ever name a host, never redirect the probe.
// checkDenyEntry reports why a ScanPolicy.Deny entry would not be understood
// by the runner, which skips what it cannot parse: a deny entry that is
// silently ignored would let a host the customer excluded be probed, so the
// whole scope is refused instead. Accepted forms (case-insensitive):
// an IP address, a CIDR, an exact DNS name, or a DNS suffix written with or
// without a leading dot ("example.com" or ".example.com"; both also deny
// subdomains). Wildcards ("*.example.com"), bracketed IPv6, zones, URLs,
// ports and empty entries are refused.
func checkDenyEntry(e string) error {
	s := strings.ToLower(strings.TrimSpace(e))
	switch {
	case s == "":
		return errors.New("empty entry")
	case strings.Contains(s, "/"):
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("%q is not a CIDR", e)
		}
		return nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return fmt.Errorf("%q: IPv6 zones are not supported", e)
		}
		return nil
	}
	n := strings.TrimPrefix(strings.TrimSuffix(s, "."), ".")
	if !validName(n) {
		return fmt.Errorf("%q is not an IP address, CIDR, DNS name or DNS suffix (wildcards are written as a suffix: .example.com)", e)
	}
	// A name whose last label is all digits and hyphens is a malformed
	// address or range ("192.0.2.1-192.0.2.9"), never a real host name.
	if last := n[strings.LastIndexByte(n, '.')+1:]; strings.Trim(last, "0123456789-") == "" {
		return fmt.Errorf("%q looks like an IP address or range, which a deny list cannot hold; list addresses or a CIDR", e)
	}
	return nil
}

func validName(n string) bool {
	if n == "" || len(n) > 253 || strings.HasSuffix(n, ".") {
		return false
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return false
			}
		}
	}
	return true
}

func containsDay(ds []time.Weekday, d time.Weekday) bool {
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

func parseHHMM(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("time %q: %w", s, err)
	}
	return t.Hour()*60 + t.Minute(), nil
}
