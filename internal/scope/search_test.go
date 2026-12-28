package scope

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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
		"dry run":                    {func(s *Scope) { s.Policy.DryRun = true }, "a search cannot be a dry run"},
		"no ranges":                  {func(s *Scope) { s.Search.Ranges = nil }, "a search has no ranges"},
		"no ports":                   {func(s *Scope) { s.Search.Ports = nil }, "a search has no ports"},
		"range not a cidr":           {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.1"} }, "search range 0 is not a CIDR block"},
		"range ipv6":                 {func(s *Scope) { s.Search.Ranges = []string{"fd00::/64"} }, "search range 0: IPv6 ranges cannot be searched"},
		"range mapped":               {func(s *Scope) { s.Search.Ranges = []string{"::ffff:10.20.0.0/104"} }, "search range 0: IPv6 ranges cannot be searched"},
		"range wider than /16":       {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/8"} }, "search range 0 is wider than /16"},
		"range public":               {func(s *Scope) { s.Search.Ranges = []string{"8.8.8.0/24"} }, "search range 0 is not a private IPv4 range"},
		"range loopback":             {func(s *Scope) { s.Search.Ranges = []string{"127.0.0.0/8"} }, "search range 0 is not a private IPv4 range"},
		"range link-local":           {func(s *Scope) { s.Search.Ranges = []string{"169.254.0.0/16"} }, "search range 0 is not a private IPv4 range"},
		"range multicast":            {func(s *Scope) { s.Search.Ranges = []string{"224.0.0.0/4"} }, "search range 0 is not a private IPv4 range"},
		"range cgnat":                {func(s *Scope) { s.Search.Ranges = []string{"100.64.0.0/10"} }, "search range 0 is not a private IPv4 range"},
		"ranges overlap":             {func(s *Scope) { s.Search.Ranges = []string{"10.20.0.0/22", "10.20.2.0/24"} }, "search ranges 0 and 1 overlap"},
		"too many ranges":            {func(s *Scope) { s.Search.Ranges = manySearchRanges(MaxSearchRanges + 1) }, "more than 32 search ranges"},
		"too many addresses":         {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/16", "10.1.0.0/16"} }, "more than 65536 addresses"},
		"too many ports":             {func(s *Scope) { s.Search.Ports = manySearchPorts(MaxSearchPorts + 1) }, "more than 16 search ports"},
		"port out of range":          {func(s *Scope) { s.Search.Ports = []int{70000} }, "search port 0 is out of range"},
		"port blocked":               {func(s *Scope) { s.Search.Ports = []int{443, 9100} }, "search port 1 is blocked for searches"},
		"port listed twice":          {func(s *Scope) { s.Search.Ports = []int{443, 443} }, "search port 1 is listed twice"},
		"too many attempts":          {func(s *Scope) { s.Search.Ranges = []string{"10.0.0.0/16"}; s.Search.Ports = sixteenPorts() }, "more than 262144 attempts"},
		"deny entry is a name":       {func(s *Scope) { s.Policy.Deny = []string{"plant.example.test"} }, "deny entry 0: a search can exclude only addresses and blocks"},
		"search with reserved cidrs": {func(s *Scope) { s.ReservedCIDRs = json.RawMessage(`["10.0.0.0/8"]`) }, "cidrs, hosts and ports are not supported"},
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
// position, never the address or port, in the metadata-only form too.
func TestSearchRefusalHidesContent(t *testing.T) {
	pub, priv := keys(t)
	s := validSearchScope()
	s.Search.Ranges = []string{"8.8.8.0/24"}
	_, err := Verify(sign(t, priv, s), pub, now)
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
}

func TestSearchLimitsPinned(t *testing.T) {
	for name, c := range map[string]struct{ got, want int }{
		"ranges":    {MaxSearchRanges, 32},
		"addresses": {MaxSearchAddresses, 65536},
		"ports":     {MaxSearchPorts, 16},
		"attempts":  {MaxSearchAttempts, 262144},
		"searches":  {MaxSearchesPerCollector, 1},
		"interval":  {MinSearchInterval, 24 * 3600},
	} {
		if c.got != c.want {
			t.Errorf("%s limit: got %d, want %d", name, c.got, c.want)
		}
	}
}

// TestSearchLines: the whole search must lie inside the collector's allow
// list; a range entirely on the deny list is refused.
func TestSearchLines(t *testing.T) {
	s := validSearchScope()
	allow := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	if err := s.CheckSearchLines(nil, allow); err != nil {
		t.Fatalf("range inside the allow list: %v", err)
	}
	if err := s.CheckSearchLines(nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no allow list: got %v, want ErrInvalid", err)
	}
	if err := s.CheckSearchLines(nil, []netip.Prefix{netip.MustParsePrefix("10.30.0.0/16")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range outside the allow list: got %v, want ErrInvalid", err)
	}
	if err := s.CheckSearchLines([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/22")}, allow); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "deny list") {
		t.Fatalf("range entirely on the deny list: %v", err)
	}
	// A range only partly on the deny list is left to the runtime, not refused.
	if err := s.CheckSearchLines([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}, allow); err != nil {
		t.Fatalf("range partly on the deny list: %v", err)
	}
	if err := validScope().CheckSearchLines(nil, allow); err != nil {
		t.Fatalf("a non-search scope has no lines to check: %v", err)
	}
}

func TestSearchHashedRemainder(t *testing.T) {
	full := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	if err := checkHashedRemainder(full, nil, false); err != nil {
		t.Fatalf("hashing off: %v", err)
	}
	if err := checkHashedRemainder(full, nil, true); err != nil {
		t.Fatalf("a full /24: %v", err)
	}
	small := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/28")}
	if err := checkHashedRemainder(small, nil, true); err != nil {
		t.Fatalf("a /28 with 16 addresses: %v", err)
	}
	ex2 := []netip.Prefix{netip.MustParsePrefix("10.20.0.1/32"), netip.MustParsePrefix("10.20.0.2/32")}
	if err := checkHashedRemainder(small, ex2, true); err != nil {
		t.Fatalf("a /28 with two excluded (14 left): %v", err)
	}
	ex3 := append(append([]netip.Prefix{}, ex2...), netip.MustParsePrefix("10.20.0.3/32"))
	if err := checkHashedRemainder(small, ex3, true); err == nil || err.Error() != "leave this block out, or search more of it" {
		t.Fatalf("a /28 with three excluded (13 left): %v", err)
	}
	wide := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/22")}
	if err := checkHashedRemainder(wide, nil, true); err != nil {
		t.Fatalf("a /22 covering four full /24s: %v", err)
	}
	mixed := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/28"), netip.MustParsePrefix("10.20.1.0/24")}
	if err := checkHashedRemainder(mixed, nil, true); err != nil {
		t.Fatalf("a /28 and a full /24: %v", err)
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
