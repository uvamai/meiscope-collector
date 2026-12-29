package scope

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// collectorCases is the shared case file beside the contract: the same cases
// the core and the collector must both pass. It is copied here verbatim;
// refresh it from the contract when the contract changes.
type collectorCases struct {
	SearchLimits []searchLimitCase `json:"search_limits"`
	TwoSearches  []twoSearchCase   `json:"two_searches"`
}

type searchLimitCase struct {
	Name         string   `json:"name"`
	Ranges       []string `json:"ranges"`
	Ports        []int    `json:"ports"`
	Deny         []string `json:"deny"`
	MetadataOnly bool     `json:"metadata_only"`
	Valid        bool     `json:"valid"`
	Reason       string   `json:"reason"`
}

type twoSearchCase struct {
	Name    string `json:"name"`
	Running string `json:"running"`
	Scopes  []struct {
		ID        string `json:"id"`
		NotBefore string `json:"not_before"`
	} `json:"scopes"`
	Keep string `json:"keep"`
}

func loadCollectorCases(t *testing.T) collectorCases {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "collector-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c collectorCases
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCollectorCasesSearchLimits runs every shared search-limit case against
// the checks: a valid case must pass every check and end in "not supported";
// an invalid case must be refused. The hashing rule (metadata_only) is turned
// on only for its own cases.
func TestCollectorCasesSearchLimits(t *testing.T) {
	cases := loadCollectorCases(t)
	if len(cases.SearchLimits) != 88 {
		t.Fatalf("search_limits: got %d cases, want 88", len(cases.SearchLimits))
	}
	for _, c := range cases.SearchLimits {
		t.Run(c.Name, func(t *testing.T) {
			old := hashing
			hashing = c.MetadataOnly
			defer func() { hashing = old }()

			sc := Scope{
				ID: "case", TenantID: "tenant", Version: 1,
				Search:        &Search{Ranges: c.Ranges, Ports: c.Ports, MaxPerSecond: 1},
				Policy:        ScanPolicy{RatePer24: 1, Burst: 1, Deny: c.Deny},
				Authorisation: Authorisation{By: "a@example.test", At: now, Document: "d"},
			}
			err := sc.validate()
			if c.Valid {
				if !errors.Is(err, ErrSearchNotSupported) {
					t.Fatalf("valid case: got %v, want ErrSearchNotSupported", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid case (reason %q): got %v, want ErrInvalid", c.Reason, err)
			}
		})
	}
}

// TestCollectorCasesTwoSearchesPresent: rule 6 is later work, but the shared
// cases for it must be readable and well-formed so they can be picked up.
func TestCollectorCasesTwoSearchesPresent(t *testing.T) {
	cases := loadCollectorCases(t)
	if len(cases.TwoSearches) != 5 {
		t.Fatalf("two_searches: got %d cases, want 5", len(cases.TwoSearches))
	}
	for _, c := range cases.TwoSearches {
		if c.Keep == "" {
			t.Errorf("%s: no keep", c.Name)
		}
	}
}
