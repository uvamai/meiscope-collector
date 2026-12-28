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
	if _, err := Verify(sign(t, priv, validSearchScope()), pub, now); !errors.Is(err, ErrSearchNotSupported) {
		t.Fatalf("a valid search order: got %v, want ErrSearchNotSupported", err)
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
		"zero rate":                  {func(s *Scope) { s.Policy.RatePer24 = 0 }, "rate_per_24 must be in (0, 10]"},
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
	m["search"].(map[string]any)["ports"] = []string{"443"}
	_, err = Verify(sign(t, priv, m), pub, now)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
	if strings.Contains(err.Error(), "443") {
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

// TestSearchLowersFixedLimits: a search that asks for a rate, burst, timeout
// or canary above the fixed limit is lowered to that limit and keeps the
// lowered value, rather than being refused.
func TestSearchLowersFixedLimits(t *testing.T) {
	sc := validSearchScope()
	sc.Policy.RatePer24 = 20
	sc.Policy.Burst = 20
	sc.Policy.ConnectTimeoutSeconds = 99
	sc.Policy.CanaryPercent = 200
	if err := sc.validate(); !errors.Is(err, ErrSearchNotSupported) {
		t.Fatalf("a search above the fixed limits: %v", err)
	}
	if sc.Policy.RatePer24 != MaxRatePer24 {
		t.Errorf("rate: got %v, want %v", sc.Policy.RatePer24, MaxRatePer24)
	}
	if sc.Policy.Burst != MaxBurst {
		t.Errorf("burst: got %d, want %d", sc.Policy.Burst, MaxBurst)
	}
	if sc.Policy.ConnectTimeoutSeconds != MaxConnectTimeout {
		t.Errorf("timeout: got %d, want %d", sc.Policy.ConnectTimeoutSeconds, MaxConnectTimeout)
	}
	if sc.Policy.CanaryPercent != 100 {
		t.Errorf("canary: got %v, want 100", sc.Policy.CanaryPercent)
	}
	// Values at or below the limit are kept.
	sc = validSearchScope()
	sc.Policy.RatePer24 = 2
	sc.Policy.Burst = 3
	sc.Policy.ConnectTimeoutSeconds = 4
	sc.Policy.CanaryPercent = 5
	if err := sc.validate(); !errors.Is(err, ErrSearchNotSupported) {
		t.Fatalf("a search within the fixed limits: %v", err)
	}
	if sc.Policy.RatePer24 != 2 || sc.Policy.Burst != 3 || sc.Policy.ConnectTimeoutSeconds != 4 || sc.Policy.CanaryPercent != 5 {
		t.Fatalf("values within the limits changed: %+v", sc.Policy)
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
	old := hashing
	hashing = true
	defer func() { hashing = old }()
	if err := sc.validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "fewer than 14") {
		t.Fatalf("mapped exclusion had no effect: %v", err)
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
