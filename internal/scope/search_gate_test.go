package scope

import (
	"errors"
	"testing"
)

// TestSearchSizeLimitRefusedBeforeDial: a search range wider than /16 or one
// that pushes the address total over MaxSearchAddresses is refused at
// verification, before a search runner can dial anything.
func TestSearchSizeLimitRefusedBeforeDial(t *testing.T) {
	pub, priv := keys(t)
	for name, ranges := range map[string][]string{
		"one /8":       {"10.0.0.0/8"},
		"one /15":      {"10.2.0.0/15"},
		"two /16s":     {"10.0.0.0/16", "10.1.0.0/16"},
		"/16 plus /32": {"10.0.0.0/16", "10.1.0.1/32"},
	} {
		t.Run(name, func(t *testing.T) {
			s := validSearchScope()
			s.Search.Ranges = ranges
			s.Search.Ports = []int{443} // one port, so only the address limit can fire
			if _, err := Verify(sign(t, priv, s), pub, now); !errors.Is(err, ErrInvalid) {
				t.Errorf("got %v, want refused", err)
			}
		})
	}
	// A single /16 is exactly the maximum address total and passes the size
	// checks; it is refused only because searches are not supported yet.
	s := validSearchScope()
	s.Search.Ranges = []string{"10.0.0.0/16"}
	if _, err := Verify(sign(t, priv, s), pub, now); !errors.Is(err, ErrSearchNotSupported) {
		t.Errorf("one /16: got %v, want ErrSearchNotSupported", err)
	}
}

// TestSearchFailClosedStartsNothing: an empty, unreadable or mixed search
// order is refused at verification, so nothing starts.
func TestSearchFailClosedStartsNothing(t *testing.T) {
	pub, priv := keys(t)
	for name, mutate := range map[string]func(*Scope){
		"no ranges":          func(s *Scope) { s.Search.Ranges = nil },
		"unparsable range":   func(s *Scope) { s.Search.Ranges = []string{"not-a-block"} },
		"targets and search": func(s *Scope) { s.Targets = []Target{{Host: "mail.example.test", Port: 443}} },
	} {
		t.Run(name, func(t *testing.T) {
			s := validSearchScope()
			mutate(&s)
			got, err := Verify(sign(t, priv, s), pub, now)
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("got %v, want ErrInvalid", err)
			}
			if got != nil {
				t.Errorf("got a scope, want nothing")
			}
		})
	}
}
