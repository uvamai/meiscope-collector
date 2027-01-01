package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// validSearchScope is a search order that passes every check, so it reaches
// the final "not supported" refusal.
func validSearchScope() Scope {
	return Scope{
		ID: "search-1", TenantID: "tenant-1", Version: 1,
		Search: &Search{
			Ranges:       []string{"10.20.0.0/22"},
			Ports:        []int{443, 636, 8443, 9443},
			MaxPerSecond: 10,
		},
		Policy:        ScanPolicy{RatePer24: 1, Burst: 1},
		Authorisation: Authorisation{By: "ciso@example.test", At: now.Add(-24 * time.Hour), Document: "CHG-1234"},
		NotBefore:     now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
}

func TestSearchRefusedAfterChecksPass(t *testing.T) {
	pub, priv := keys(t)
	if _, err := Verify(sign(t, priv, validSearchScope()), pub, now); err != nil {
		t.Fatalf("a valid search order: got %v, want it accepted", err)
	}
}

// TestSearchRefuses: one violation refuses the whole search, and each error
// names the rule and the position, never the entry's content.
func TestSearchRefuses(t *testing.T) {
	pub, priv := keys(t)
	mutate := func(f func(*Scope)) error {
		s := validSearchScope()
		f(&s)
		_, err := Verify(sign(t, priv, s), pub, now)
		return err
	}
	for name, tc := range map[string]struct {
		change func(*Scope)
		text   string
	}{
		"targets and search":         {func(s *Scope) { s.Targets = []Target{{Host: "mail.example.test", Port: 443}} }, "a search and explicit targets cannot both be set"},
		"names by ip":                {func(s *Scope) { s.NamesByIP = map[string][]string{"10.20.0.1": {"a.example.test"}} }, "names_by_ip cannot be set on a search"},
		"domains":                    {func(s *Scope) { s.Domains = []string{"example.test"} }, "domains cannot be set on a search"},
		"dry run":                    {func(s *Scope) { s.Policy.DryRun = true }, "a search cannot be a dry run"},
		"max per second zero":        {func(s *Scope) { s.Search.MaxPerSecond = 0 }, "max_per_second must be 1..10"},
		"max per second negative":    {func(s *Scope) { s.Search.MaxPerSecond = -1 }, "max_per_second must be 1..10"},
		"max per second eleven":      {func(s *Scope) { s.Search.MaxPerSecond = 11 }, "max_per_second must be 1..10"},
		"interval too short":         {func(s *Scope) { s.RescanIntervalSeconds = 60 }, "rescan_interval_seconds must be at least 86400 for a search"},
		"zero rate":                  {func(s *Scope) { s.Policy.RatePer24 = 0 }, "rate_per_24 must be in (0, 1]"},
		"bad window":                 {func(s *Scope) { s.Policy.Windows = []Window{{Start: "25:00", End: "01:00"}} }, "window 0: start is not HH:MM"},
		"no ranges":                  {func(s *Scope) { s.Search.Ranges = nil }, "a search has no ranges"},
		"no ports":                   {func(s *Scope) { s.Search.Ports = nil }, "a search has no ports"},
		"range not a cidr":           {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.1"} }, "search range 0 is not a CIDR block"},
		"range not canonical":        {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.7/22"} }, "search range 0 is not written with its first address"},
		"range ipv6":                 {func(s *Scope) { s.Search.Ranges = []string{"fd00::/64"} }, "search range 0: IPv6 ranges cannot be searched"},
		"range mapped":               {func(s *Scope) { s.Search.Ranges = []string{"::ffff:10.20.0.0/104"} }, "search range 0: IPv6 ranges cannot be searched"},
		"range wider than /16":       {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/8"} }, "search range 0 is wider than /16"},
		"range a /15":                {func(s *Scope) { s.Search.Ranges = []string{"10.2.0.0/15"} }, "search range 0 is wider than /16"},
		"range public":               {func(s *Scope) { s.Search.Ranges = []string{"8.8.8.0/24"} }, "search range 0 is not a private IPv4 range"},
		"range 172.15 not private":   {func(s *Scope) { s.Search.Ranges = []string{"172.15.0.0/16"} }, "search range 0 is not a private IPv4 range"},
		"range loopback":             {func(s *Scope) { s.Search.Ranges = []string{"127.0.0.0/8"} }, "search range 0 is not a private IPv4 range"},
		"range link-local":           {func(s *Scope) { s.Search.Ranges = []string{"169.254.0.0/16"} }, "search range 0 is not a private IPv4 range"},
		"range multicast":            {func(s *Scope) { s.Search.Ranges = []string{"224.0.0.0/4"} }, "search range 0 is not a private IPv4 range"},
		"range cgnat":                {func(s *Scope) { s.Search.Ranges = []string{"100.64.0.0/10"} }, "search range 0 is not a private IPv4 range"},
		"second range public":        {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.0/22", "8.8.8.0/24"} }, "search range 1 is not a private IPv4 range"},
		"ranges overlap":             {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.0/22", "10.20.2.0/24"} }, "search ranges 0 and 1 overlap"},
		"too many ranges":            {func(s *Scope) { s.Search.Ranges = manySearchRanges(MaxSearchRanges + 1) }, "more than 32 search ranges"},
		"too many addresses":         {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/16", "10.1.0.0/16"} }, "more than 65536 addresses"},
		"too many ports":             {func(s *Scope) { s.Search.Ports = manySearchPorts(MaxSearchPorts + 1) }, "more than 16 search ports"},
		"port out of range":          {func(s *Scope) { s.Search.Ports = []int{70000} }, "search port 0 is out of range"},
		"port zero":                  {func(s *Scope) { s.Search.Ports = []int{0} }, "search port 0 is out of range"},
		"port blocked":               {func(s *Scope) { s.Search.Ports = []int{443, 9100} }, "search port 1 is blocked for searches"},
		"port listed twice":          {func(s *Scope) { s.Search.Ports = []int{443, 443} }, "search port 1 is listed twice"},
		"too many attempts":          {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/16"}; s.Search.Ports = sixteenPorts() }, "more than 262144 attempts"},
		"deny entry is a name":       {func(s *Scope) { s.Policy.Deny = []string{"plant.example.test"} }, "deny entry 0: a search can exclude only addresses and blocks"},
		"search with reserved cidrs": {func(s *Scope) { s.ReservedCIDRs = json.RawMessage(`["10.0.0.0/8"]`) }, "cidrs, hosts and ports are not supported"},
		"search with reserved hosts": {func(s *Scope) { s.ReservedHosts = json.RawMessage(`["mail.example.test"]`) }, "cidrs, hosts and ports are not supported"},
		"search with reserved ports": {func(s *Scope) { s.ReservedPorts = json.RawMessage(`[443]`) }, "cidrs, hosts and ports are not supported"},
		"interval one below":         {func(s *Scope) { s.RescanIntervalSeconds = MinSearchInterval - 1 }, "rescan_interval_seconds must be at least 86400 for a search"},
		"burst zero":                 {func(s *Scope) { s.Policy.Burst = 0 }, "burst must be 1..1"},
		"burst negative":             {func(s *Scope) { s.Policy.Burst = -1 }, "burst must be 1..1"},
		"negative canary":            {func(s *Scope) { s.Policy.CanaryPercent = -1 }, "canary_percent must be 0..1"},
		"negative timeout":           {func(s *Scope) { s.Policy.ConnectTimeoutSeconds = -1 }, "connect_timeout_seconds must be 1..5"},
		"bad window end":             {func(s *Scope) { s.Policy.Windows = []Window{{Start: "01:00", End: "25:00"}} }, "window 0: end is not HH:MM"},
	} {
		err := mutate(tc.change)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: got %q, want text containing %q", name, err.Error(), tc.text)
		}
	}
}

// TestSearchRefusalHidesContent: a search's refusal must name only the
// position, never the address or port, in the full text and in the
// metadata-only form.
func TestSearchRefusalHidesContent(t *testing.T) {
	pub, priv := keys(t)
	s := validSearchScope()
	s.Search.Ranges = []string{"8.8.8.0/24"}
	_, err := Verify(sign(t, priv, s), pub, now)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("public range: %v", err)
	}
	if strings.Contains(err.Error(), "8.8.8.0") {
		t.Fatalf("refusal leaks the range: %q", err.Error())
	}
	var hides interface{ NoName() string }
	if !errors.As(err, &hides) {
		t.Fatalf("refusal %v does not offer a NoName form", err)
	}
	if strings.Contains(hides.NoName(), "8.8.8.0") {
		t.Fatalf("NoName leaks the range: %q", hides.NoName())
	}
	s = validSearchScope()
	s.Search.Ports = []int{9100}
	_, err = Verify(sign(t, priv, s), pub, now)
	if !errors.As(err, &hides) || strings.Contains(hides.NoName(), "9100") {
		t.Fatalf("port refusal leaks content: %v", err)
	}
	if strings.Contains(err.Error(), "9100") {
		t.Fatalf("port refusal leaks content in the full text: %q", err.Error())
	}
	// A bad window must not put the window text (which may be address-shaped)
	// into the error.
	s = validSearchScope()
	s.Policy.Windows = []Window{{Start: "10.7.7.7", End: "01:00"}}
	_, err = Verify(sign(t, priv, s), pub, now)
	if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "10.7.7.7") {
		t.Fatalf("window refusal leaks content: %v", err)
	}
}

// TestSearchJSONErrorHidesContent: a payload that fails to decode must not
// put the value it failed on (a port, a range) into the error text.
func TestSearchJSONErrorHidesContent(t *testing.T) {
	pub, priv := keys(t)
	var m map[string]any
	b, err := json.Marshal(validSearchScope())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["search"].(map[string]any)["ports"] = []any{9443.5}
	_, err = Verify(sign(t, priv, m), pub, now)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
	if strings.Contains(err.Error(), "9443.5") {
		t.Fatalf("JSON error leaks content: %q", err.Error())
	}
}

func TestSearchLimitsPinned(t *testing.T) {
	for name, c := range map[string]struct{ got, want int }{
		"ranges":      {MaxSearchRanges, 32},
		"addresses":   {MaxSearchAddresses, 65536},
		"ports":       {MaxSearchPorts, 16},
		"attempts":    {MaxSearchAttempts, 262144},
		"searches":    {MaxSearchesPerCollector, 1},
		"interval":    {MinSearchInterval, 24 * 3600},
		"min per sec": {MinSearchPerSecond, 1},
		"max per sec": {MaxSearchPerSecond, 10},
	} {
		if c.got != c.want {
			t.Errorf("%s limit: got %d, want %d", name, c.got, c.want)
		}
	}
}

// TestSearchDefaultsPinned: an omitted connect timeout and canary (both left
// at 0) become 5 s and 1 %, pinned as numbers.
func TestSearchDefaultsPinned(t *testing.T) {
	sc := validSearchScope()
	if err := sc.validate(); err != nil {
		t.Fatalf("a search with omitted timeout and canary: %v", err)
	}
	if sc.Policy.ConnectTimeoutSeconds != 5 {
		t.Errorf("omitted connect_timeout_seconds: got %d, want 5", sc.Policy.ConnectTimeoutSeconds)
	}
	if sc.Policy.CanaryPercent != 1 {
		t.Errorf("omitted canary_percent: got %v, want 1", sc.Policy.CanaryPercent)
	}
}

// TestSearchLowersFixedLimits: a search that asks for a rate, burst, timeout
// or canary at the ordinary scan limits is lowered to the search's own fixed
// limits (1 per /24 per second, burst 1, 5 s timeout, 1 % canary) and keeps
// the lowered value, rather than being refused; a gentler value stays.
func TestSearchLowersFixedLimits(t *testing.T) {
	sc := validSearchScope()
	sc.Policy.RatePer24 = 10
	sc.Policy.Burst = 10
	sc.Policy.ConnectTimeoutSeconds = 15
	sc.Policy.CanaryPercent = 100
	if err := sc.validate(); err != nil {
		t.Fatalf("a search at the scan limits: %v", err)
	}
	if sc.Policy.RatePer24 != 1 || sc.Policy.Burst != 1 || sc.Policy.ConnectTimeoutSeconds != 5 || sc.Policy.CanaryPercent != 1 {
		t.Fatalf("scan limits not lowered to 1/1/5/1: %+v", sc.Policy)
	}

	// A gentler rate stays; the others stay too when below the fixed limits.
	sc = validSearchScope()
	sc.Policy.RatePer24 = 0.5
	sc.Policy.Burst = 1
	sc.Policy.ConnectTimeoutSeconds = 3
	sc.Policy.CanaryPercent = 0.5
	if err := sc.validate(); err != nil {
		t.Fatalf("a search below the fixed limits: %v", err)
	}
	if sc.Policy.RatePer24 != 0.5 || sc.Policy.Burst != 1 || sc.Policy.ConnectTimeoutSeconds != 3 || sc.Policy.CanaryPercent != 0.5 {
		t.Fatalf("values below the limits changed: %+v", sc.Policy)
	}
}

// rule4BlockedPorts is the independent table of the ports rule 4 refuses in a
// search. It must match blockedSearchPorts exactly, so a dropped or added
// port is caught, not just the ports the list happens to hold.
var rule4BlockedPorts = []int{
	23,
	102, 104,
	502, 515, 631, 789,
	1911, 1962, 2222, 2404, 2455, 2575, 2761, 2762,
	3671,
	4001, 4002, 4003, 4004, 4005, 4006, 4007, 4008, 4009, 4010,
	4840, 4843, 4911, 5006, 5007, 5094,
	9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107,
	9600, 10001, 11112, 11740,
	18245, 18246, 19998, 19999, 20000, 20547,
	44818, 47808,
}

func TestSearchBlockedPorts(t *testing.T) {
	if len(rule4BlockedPorts) != 52 {
		t.Fatalf("rule 4 table: got %d ports, want 52", len(rule4BlockedPorts))
	}
	if len(blockedSearchPorts) != 52 {
		t.Fatalf("blocked port list: got %d ports, want 52", len(blockedSearchPorts))
	}
	got := slices.Sorted(slices.Values(blockedSearchPorts))
	want := slices.Sorted(slices.Values(rule4BlockedPorts))
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("blocked port list differs from rule 4:\n got %v\nwant %v", got, want)
	}
	for _, p := range rule4BlockedPorts {
		if !isBlockedSearchPort(p) {
			t.Errorf("port %d is not blocked", p)
		}
		if err := searchPorts([]int{p}); !errors.Is(err, ErrInvalid) {
			t.Errorf("port %d: got %v, want refused", p, err)
		}
	}
	// The neighbours of every blocked range are allowed.
	for _, p := range []int{22, 24, 101, 103, 105, 501, 503, 4000, 4011, 9099, 9108, 19997, 20001} {
		if isBlockedSearchPort(p) {
			t.Errorf("port %d is wrongly blocked", p)
		}
	}
}

// TestSearchPrivateRangeEdges: the three private blocks are accepted at their
// edges and refused just outside them, so widening a block is caught.
func TestSearchPrivateRangeEdges(t *testing.T) {
	for _, r := range []string{
		"10.0.0.0/24", "10.255.255.0/24",
		"172.16.0.0/16", "172.31.255.0/24",
		"192.168.0.0/16", "192.168.255.0/24",
	} {
		if _, _, err := searchRanges([]string{r}); err != nil {
			t.Errorf("%s: got %v, want valid", r, err)
		}
	}
	for _, r := range []string{
		"172.15.255.0/24", "172.32.0.0/16", "192.167.255.0/24", "192.169.0.0/16", "11.0.0.0/16",
	} {
		if _, _, err := searchRanges([]string{r}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want refused", r, err)
		}
	}
}

// TestSearchRangesCanonical: a range must be written with its first address,
// also when surrounded by spaces or a line end, and the canonical block is
// what is handed on.
func TestSearchRangesCanonical(t *testing.T) {
	for _, r := range []string{"10.0.0.7/22", " 10.0.0.7/22", "10.0.0.7/22\n", "\n10.0.0.7/22 "} {
		prefixes, _, err := searchRanges([]string{r})
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: got %v, want ErrInvalid", r, err)
		}
		_ = prefixes
	}
	if prefixes, _, err := searchRanges([]string{"10.20.0.0/22"}); err != nil {
		t.Fatalf("canonical range refused: %v", err)
	} else if prefixes[0] != netip.MustParsePrefix("10.20.0.0/22") {
		t.Fatalf("handed on %v, want the canonical block", prefixes[0])
	}
}

// TestSearchLines: the whole search must lie inside the collector's allow
// list; a range the deny list covers entirely is left out and counted.
func TestSearchLines(t *testing.T) {
	s := validSearchScope()
	allow := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	if n, err := s.CheckSearchLines(nil, allow); n != 0 || err != nil {
		t.Fatalf("range inside the allow list: %d, %v", n, err)
	}
	if _, err := s.CheckSearchLines(nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no allow list: got %v, want ErrInvalid", err)
	}
	if _, err := s.CheckSearchLines(nil, []netip.Prefix{netip.MustParsePrefix("10.30.0.0/16")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range outside the allow list: got %v, want ErrInvalid", err)
	}
	// A range entirely on the deny list is left out and counted, not refused.
	if n, err := s.CheckSearchLines([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/22")}, allow); n != 1 || err != nil {
		t.Fatalf("range entirely on the deny list: %d, %v", n, err)
	}
	// A range only partly on the deny list is left to the runtime.
	if n, err := s.CheckSearchLines([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, allow); n != 0 || err != nil {
		t.Fatalf("range partly on the deny list: %d, %v", n, err)
	}
	if n, err := validScope().CheckSearchLines(nil, allow); n != 0 || err != nil {
		t.Fatalf("a non-search scope has no lines to check: %d, %v", n, err)
	}

	// A range split over two allow blocks together is allowed.
	s2 := validSearchScope()
	s2.Search.Ranges = []string{"10.20.0.0/23"}
	two := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.20.1.0/24")}
	if n, err := s2.CheckSearchLines(nil, two); n != 0 || err != nil {
		t.Fatalf("range covered by two allow blocks: %d, %v", n, err)
	}
	// A range denied by two deny blocks together is left out.
	s3 := validSearchScope()
	s3.Search.Ranges = []string{"10.20.0.0/23"}
	if n, err := s3.CheckSearchLines([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.20.1.0/24")}, allow); n != 1 || err != nil {
		t.Fatalf("range denied by two deny blocks: %d, %v", n, err)
	}
	// An unreadable or empty range is refused.
	s4 := validSearchScope()
	s4.Search.Ranges = []string{"not a block"}
	if _, err := s4.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unreadable range: got %v, want ErrInvalid", err)
	}
	// A range with white space around it is refused, not trimmed.
	s5 := validSearchScope()
	s5.Search.Ranges = []string{" 10.20.0.0/22"}
	if _, err := s5.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range with white space: got %v, want ErrInvalid", err)
	}
	// CheckSearchLines refuses a range with host bits and a range wider than
	// /16 on its own, before the allow-list walk (Verify refuses both first).
	s6 := validSearchScope()
	s6.Search.Ranges = []string{"10.20.0.255/24"}
	if _, err := s6.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range with host bits: got %v, want ErrInvalid", err)
	}
	s7 := validSearchScope()
	s7.Search.Ranges = []string{"10.20.0.0/15"}
	wide := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if _, err := s7.CheckSearchLines(nil, wide); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range wider than /16: got %v, want ErrInvalid", err)
	}
}

// TestSearchHashedRemainder: rule 5, only when hashing is on.
func TestSearchHashedRemainder(t *testing.T) {
	full := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	if checkHashedRemainder(full, nil, false) {
		t.Fatalf("hashing off: reported too small")
	}
	if checkHashedRemainder(full, nil, true) {
		t.Fatalf("a full /24: reported too small")
	}
	small := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/28")}
	if checkHashedRemainder(small, nil, true) {
		t.Fatalf("a /28 with 16 addresses: reported too small")
	}
	ex2 := []netip.Prefix{netip.MustParsePrefix("10.20.0.1/32"), netip.MustParsePrefix("10.20.0.2/32")}
	if checkHashedRemainder(small, ex2, true) {
		t.Fatalf("a /28 with two excluded (14 left): reported too small")
	}
	ex3 := append(append([]netip.Prefix{}, ex2...), netip.MustParsePrefix("10.20.0.3/32"))
	if !checkHashedRemainder(small, ex3, true) {
		t.Fatalf("a /28 with three excluded (13 left): not refused")
	}
	wide := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/22")}
	if checkHashedRemainder(wide, nil, true) {
		t.Fatalf("a /22 covering four full /24s: reported too small")
	}
	mixed := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/28"), netip.MustParsePrefix("10.20.1.0/24")}
	if checkHashedRemainder(mixed, nil, true) {
		t.Fatalf("a /28 and a full /24: reported too small")
	}
	// A /24 with 13 addresses left to try (the skipped first and last are not
	// counted) is refused; with 15 left it stands.
	ex13 := []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/25"),
		netip.MustParsePrefix("10.20.0.128/26"),
		netip.MustParsePrefix("10.20.0.192/27"),
		netip.MustParsePrefix("10.20.0.224/28"),
		netip.MustParsePrefix("10.20.0.240/32"),
		netip.MustParsePrefix("10.20.0.241/32"),
	}
	if !checkHashedRemainder(full, ex13, true) {
		t.Fatalf("a /24 with 13 left: not refused")
	}
	ex15 := []netip.Prefix{
		netip.MustParsePrefix("10.20.0.0/25"),
		netip.MustParsePrefix("10.20.0.128/26"),
		netip.MustParsePrefix("10.20.0.192/27"),
		netip.MustParsePrefix("10.20.0.224/28"),
	}
	if checkHashedRemainder(full, ex15, true) {
		t.Fatalf("a /24 with 15 left: refused")
	}
	// A /24 wholly excluded is left out (none to try), not refused.
	whole := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/23")}
	exWhole := []netip.Prefix{netip.MustParsePrefix("10.20.1.0/24")}
	if checkHashedRemainder(whole, exWhole, true) {
		t.Fatalf("a /23 with one /24 wholly excluded: refused")
	}
	// Two small ranges in one /24 count together; in two /24s they do not.
	together := []netip.Prefix{netip.MustParsePrefix("10.20.0.8/29"), netip.MustParsePrefix("10.20.0.16/29")}
	if checkHashedRemainder(together, nil, true) {
		t.Fatalf("two /29 in one /24: refused")
	}
	apart := []netip.Prefix{netip.MustParsePrefix("10.20.0.8/29"), netip.MustParsePrefix("10.20.1.8/29")}
	if !checkHashedRemainder(apart, nil, true) {
		t.Fatalf("two /29 in two /24: not refused")
	}
}

// TestSearchUnmapsExclusions: an exclusion written as an IPv4-mapped block
// names the IPv4 block it carries and has its effect, exactly as the probe's
// deny list does.
func TestSearchUnmapsExclusions(t *testing.T) {
	// ::ffff:10.20.0.0/125 carries 10.20.0.0/29, which excludes the first
	// three addresses of a /28, leaving 13 -> block too small when hashing.
	sc := validSearchScope()
	sc.Search.Ranges = []string{"10.20.0.0/28"}
	sc.Policy.Deny = []string{"::ffff:10.20.0.0/125"}
	if err := validateAs(&sc, true); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fewer than 14") {
		t.Fatalf("mapped exclusion had no effect: %v", err)
	}
}

// TestSearchRefusesWhitespace: a range or exclusion with white space around it
// is refused, not trimmed, so an order must name the exact block or address.
func TestSearchRefusesWhitespace(t *testing.T) {
	for _, r := range []string{
		" 10.0.0.0/24", "10.0.0.0/24 ", "\t10.0.0.0/24", "10.0.0.0/24\t",
		"10.0.0.0/24\n", "\n10.0.0.0/24", "\u00a010.0.0.0/24", "10.0.0.0/24\u00a0",
	} {
		if _, _, err := searchRanges([]string{r}); !errors.Is(err, ErrInvalid) {
			t.Errorf("range %q: got %v, want refused", r, err)
		}
	}
	pub, priv := keys(t)
	for _, e := range []string{" 10.0.0.5", "10.0.0.5 ", "\t10.0.0.5", "10.0.0.5\n", "\u00a010.0.0.5"} {
		s := validSearchScope()
		s.Policy.Deny = []string{e}
		if _, err := Verify(sign(t, priv, s), pub, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("exclusion %q: got %v, want refused", e, err)
		}
	}
}

// TestSearchExclusionExactForm: an excluded address or block must be written
// in its exact form; the same value written another way is refused.
func TestSearchExclusionExactForm(t *testing.T) {
	for _, s := range []string{"10.20.0.5", "10.20.0.0/24", "2001:db8::5", "2001:db8::/64"} {
		if !isAddrOrBlock(s) {
			t.Errorf("%q: exact form refused", s)
		}
	}
	for _, s := range []string{"2001:DB8::5", "2001:DB8::/64"} {
		if isAddrOrBlock(s) {
			t.Errorf("%q: non-exact form accepted", s)
		}
	}
}

// TestSearchOverlapAnyRange: two ranges that overlap each other are refused
// even when neither overlaps the first, so the overlap check is not against
// the first range only.
func TestSearchOverlapAnyRange(t *testing.T) {
	if _, _, err := searchRanges([]string{"10.20.0.0/22", "10.30.0.0/24", "10.30.0.0/24"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("overlap in the 2nd and 3rd range: got %v, want refused", err)
	}
}

// TestSearchLinesEveryRange: a range that is not on the allow list is refused
// also when it is not the first range, so the local lines are checked for
// every range.
func TestSearchLinesEveryRange(t *testing.T) {
	s := validSearchScope()
	s.Search.Ranges = []string{"10.20.0.0/24", "10.30.0.0/24"}
	allow := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	if _, err := s.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a second range outside the allow list: got %v, want refused", err)
	}
}

// TestSearchHashedRemainderNotFirstBlock: a too-small remainder in the second
// /24 (not the first) is refused, so the hashing rule checks every /24 block.
func TestSearchHashedRemainderNotFirstBlock(t *testing.T) {
	ranges := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.20.1.0/29")}
	if !checkHashedRemainder(ranges, nil, true) {
		t.Fatalf("a /29 in the second /24: not refused")
	}
}

// TestSearchHashedCollectorRefusesSmallBlock (M-R1): a signed /29 or /30 is
// valid for a collector that sends host names, and refused by one that hashes
// them; an order that is not a search is never refused by the rule.
func TestSearchHashedCollectorRefusesSmallBlock(t *testing.T) {
	for _, r := range []string{"10.20.0.0/29", "10.20.0.0/30"} {
		sc := validSearchScope()
		sc.Search.Ranges = []string{r}
		if err := validateAs(&sc, false); err != nil {
			t.Fatalf("%s refused by a collector that does not hash: %v", r, err)
		}
		if err := validateAs(&sc, true); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fewer than 14") {
			t.Fatalf("%s accepted by a hashing collector: %v", r, err)
		}
	}
	plain := Scope{}
	if err := plain.CheckHashedSearch(true); err != nil {
		t.Fatalf("an order without a search: %v", err)
	}
}

// validateAs checks sc as the collector does before a search runs: the order
// itself, then the smallest-block rule in the collector's own mode.
func validateAs(sc *Scope, hashed bool) error {
	if err := sc.validate(); err != nil {
		return err
	}
	return sc.CheckHashedSearch(hashed)
}

// TestSearchUnmapsSingleMappedAddress: a single IPv4-mapped address exclusion
// is unmapped to the IPv4 address it carries, like a mapped block.
func TestSearchUnmapsSingleMappedAddress(t *testing.T) {
	sc := validSearchScope()
	sc.Search.Ranges = []string{"10.20.0.0/28"}
	sc.Policy.Deny = []string{"::ffff:10.20.0.5", "::ffff:10.20.0.6", "::ffff:10.20.0.7"}
	if err := validateAs(&sc, true); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fewer than 14") {
		t.Fatalf("mapped single-address exclusions had no effect: %v", err)
	}
}

// TestSearchDecodeHidesContent: a search order that fails to decode must not
// put an address-shaped value (an unknown field name, a bad time) into the
// error text.
func TestSearchDecodeHidesContent(t *testing.T) {
	pub, priv := keys(t)
	b, err := json.Marshal(validSearchScope())
	if err != nil {
		t.Fatal(err)
	}

	unknown := map[string]any{}
	if err := json.Unmarshal(b, &unknown); err != nil {
		t.Fatal(err)
	}
	unknown["10.7.7.7"] = true
	if _, err := Verify(sign(t, priv, unknown), pub, now); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "10.7.7.7") {
		t.Fatalf("unknown field leaks its name: %v", err)
	}

	badTime := map[string]any{}
	if err := json.Unmarshal(b, &badTime); err != nil {
		t.Fatal(err)
	}
	badTime["not_before"] = "10.7.7.7"
	if _, err := Verify(sign(t, priv, badTime), pub, now); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "10.7.7.7") {
		t.Fatalf("bad time leaks its value: %v", err)
	}
}

// TestSearchDecodeHidesNamesByIPKey: a names_by_ip value of the wrong type
// fails to decode, and the error names only names_by_ip, never the key, which
// may be an address or a host name.
func TestSearchDecodeHidesNamesByIPKey(t *testing.T) {
	pub, priv := keys(t)
	for _, key := range []string{"10.7.7.7", "mail.example.test"} {
		m := map[string]any{"names_by_ip": map[string]any{key: 5}}
		if _, err := Verify(sign(t, priv, m), pub, now); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), key) {
			t.Fatalf("names_by_ip key %q leaked: %v", key, err)
		}
	}
}

// TestSearchIntervalBoundary: exactly MinSearchInterval seconds is accepted
// (one below is refused in TestSearchRefuses).
func TestSearchIntervalBoundary(t *testing.T) {
	sc := validSearchScope()
	sc.RescanIntervalSeconds = MinSearchInterval
	if err := sc.validate(); err != nil {
		t.Fatalf("interval exactly %d: %v", MinSearchInterval, err)
	}
	sc = validSearchScope()
	sc.Policy.Windows = []Window{{Start: "09:00", End: "17:00"}}
	if err := sc.validate(); err != nil {
		t.Fatalf("a valid window: %v", err)
	}
}

// TestSearchFirstAddressRefusalHidesContent: the "not written with its first
// address" refusal names the position, not the address.
func TestSearchFirstAddressRefusalHidesContent(t *testing.T) {
	pub, priv := keys(t)
	s := validSearchScope()
	s.Search.Ranges = []string{"10.20.0.7/22"}
	_, err := Verify(sign(t, priv, s), pub, now)
	if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "10.20.0.7") {
		t.Fatalf("first-address refusal leaks content: %v", err)
	}
}

// TestSearchLinesFailsClosed: CheckSearchLines refuses an IPv6 range (which
// the covered-by walk would otherwise call covered) and an empty range list.
func TestSearchLinesFailsClosed(t *testing.T) {
	s := validSearchScope()
	allow := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, r := range []string{"fd00::/64", "::/0"} {
		s.Search.Ranges = []string{r}
		if _, err := s.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
			t.Errorf("range %s: got %v, want refused", r, err)
		}
	}
	s.Search.Ranges = nil
	if _, err := s.CheckSearchLines(nil, allow); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty range list: got %v, want refused", err)
	}
}

func manySearchRanges(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.0.0.%d/32", i+1)
	}
	return out
}

func manySearchPorts(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i + 1
	}
	return out
}

func sixteenPorts() []int {
	return []int{443, 636, 8443, 9443, 25, 110, 143, 465, 587, 993, 995, 1433, 3306, 5432, 3389, 5986}
}
