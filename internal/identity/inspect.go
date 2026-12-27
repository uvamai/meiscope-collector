package identity

import "time"

// Info is what an identity says about its collector. It holds nothing to
// connect with. On a packaged install the service's user can write the texts:
// a command of root that prints them must quote them.
type Info struct {
	CollectorID string
	CoreURL     string
	NotAfter    time.Time
}

// Inspect reads the identity in dir for a command that shows or changes how
// the collector is set up. It never connects anywhere.
//
// It differs from Load in one case only: root may look at an identity in a
// directory that belongs to another user, as the state directory of the
// packaged service does. The files then have to be that user's or root's, and
// are opened under the rules of statedir. Load refuses that, and has to: root
// would otherwise trust a CA and a core that another user can change.
func Inspect(dir string) (Info, error) {
	s, err := inspect(dir)
	if err != nil {
		return Info{}, err
	}
	return Info{CollectorID: s.CollectorID(), CoreURL: s.CoreURL(), NotAfter: s.NotAfter()}, nil
}
