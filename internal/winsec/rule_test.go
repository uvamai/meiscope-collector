package winsec

import (
	"crypto/sha1" //nolint:gosec // Windows derives the SID of a service with it
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

const (
	usersSID    = "S-1-5-32-545"
	everyoneSID = "S-1-1-0"
	personSID   = "S-1-5-21-1-2-3-1001"
)

// sidOf derives the SID of a service from its name, as Windows does.
func sidOf(name string) string {
	var b []byte
	for _, c := range utf16.Encode([]rune(strings.ToUpper(name))) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	sum := sha1.Sum(b) //nolint:gosec // as above
	s := "S-1-5-80"
	for i := 0; i < len(sum); i += 4 {
		s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return s
}

func TestServiceSID(t *testing.T) {
	// The well-known SID of the service TrustedInstaller proves the derivation.
	if got := sidOf("TrustedInstaller"); got != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatalf("TrustedInstaller: %s", got)
	}
	if got := sidOf("MeiscopeCollector"); got != ServiceSID {
		t.Errorf("the service has %s", got)
	}
}

// made is what the collector makes under a rule.
func made(r Rule, dir bool) object {
	return object{disk: true, dir: dir, links: 1, owner: administratorsSID, hasList: true, protected: true, list: wanted(r, dir, ServiceSID)}
}

func TestWhatTheCollectorMakesPasses(t *testing.T) {
	for _, r := range []Rule{ServiceReads, ServiceWrites} {
		for _, dir := range []bool{false, true} {
			o := made(r, dir)
			if err := errors.Join(o.judge(r, ServiceSID), o.exact(r, ServiceSID)); err != nil {
				t.Errorf("rule %d, directory %t: %v", r, dir, err)
			}
		}
	}
	o := made(ServiceWrites, false)
	o.owner = ServiceSID
	if err := o.judge(ServiceWrites, ServiceSID); err != nil {
		t.Errorf("a file of the service: %v", err)
	}
	if err := o.exact(ServiceWrites, ServiceSID); !errors.Is(err, ErrRefused) {
		t.Errorf("made by the service, not by an administrator: %v", err)
	}
}

func TestJudge(t *testing.T) {
	add := func(e entry) func(*object) { return func(o *object) { o.list = append(o.list, e) } }
	both := []Rule{ServiceReads, ServiceWrites}
	reads, writes := both[:1], both[1:]
	for name, c := range map[string]struct {
		rules  []Rule
		change func(*object)
		want   string // empty: accepted
	}{
		"pipe or device":              {both, func(o *object) { o.disk = false }, "not a file on a disk"},
		"link":                        {both, func(o *object) { o.reparse = true }, "a link"},
		"second name":                 {both, func(o *object) { o.links = 2 }, "2 names"},
		"owned by a person":           {both, func(o *object) { o.owner = personSID }, "owner is " + personSID},
		"owned by the service":        {reads, func(o *object) { o.owner = ServiceSID }, "owner is " + ServiceSID},
		"no list":                     {both, func(o *object) { o.hasList, o.list = false, nil }, "no access list"},
		"unknown kind of entry":       {both, add(entry{kind: 9}), "unknown kind 9"},
		"users read":                  {both, add(entry{mask: 0x120089, sid: usersSID}), usersSID},
		"everyone, one right":         {both, add(entry{mask: 1, sid: everyoneSID}), everyoneSID},
		"everyone, no right":          {both, add(entry{sid: everyoneSID}), everyoneSID},
		"a person":                    {both, add(entry{mask: 0x120089, sid: personSID}), personSID},
		"only inherited":              {both, add(entry{flags: inheritToAll | 8, mask: 1, sid: usersSID}), usersSID},
		"service writes":              {reads, add(entry{mask: 2, sid: ServiceSID}), "0x2"},
		"service writes, generic":     {reads, add(entry{mask: genericWrite, sid: ServiceSID}), "0x40000000"},
		"service changes rights":      {both, add(entry{mask: 0x40000, sid: ServiceSID}), "0x40000"},
		"service takes over":          {both, add(entry{mask: 0x80000, sid: ServiceSID}), "0x80000"},
		"service has everything":      {both, add(entry{mask: 0x10000000, sid: ServiceSID}), "0x10000000"},
		"owner changes rights":        {both, add(entry{mask: readControl | 0x40000, sid: ownerRightsSID}), ownerRightsSID},
		"all services":                {both, add(entry{mask: 1, sid: "S-1-5-80-0"}), "S-1-5-80-0"},
		"another service":             {both, add(entry{mask: 1, sid: sidOf("Other")}), sidOf("Other")},
		"denied to a person":          {both, add(entry{kind: denyEntry, mask: fullAccess, sid: personSID}), ""},
		"owned by the system":         {both, func(o *object) { o.owner = systemSID }, ""},
		"the service's own file":      {writes, func(o *object) { o.owner = ServiceSID }, ""},
		"system and nobody else":      {both, func(o *object) { o.list = o.list[:1] }, ""},
		"empty list, nobody may read": {both, func(o *object) { o.list = nil }, ""},
	} {
		for _, r := range c.rules {
			o := made(r, false)
			c.change(&o)
			err := o.judge(r, ServiceSID)
			if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%s, rule %d: %v", name, r, err)
			}
		}
	}
	d := made(ServiceWrites, true)
	d.links = 3
	if err := d.judge(ServiceWrites, ServiceSID); err != nil {
		t.Errorf("links of a directory: %v", err)
	}
}

// TestServiceCanWrite: judge refuses rights for others, and this also rights that the
// service lacks.
func TestServiceCanWrite(t *testing.T) {
	deny := func(sid string) func(*object) {
		return func(o *object) { o.list = append(o.list, entry{kind: denyEntry, mask: 2, sid: sid}) }
	}
	last := func(o *object) *entry { return &o.list[len(o.list)-1] } // the one for the service
	for name, c := range map[string]struct {
		change func(*object)
		err    error // the sentinel the refusal must have; nil when accepted
		want   string
	}{
		"as the collector makes it":      {func(*object) {}, nil, ""},
		"made by the service":            {func(o *object) { o.owner = ServiceSID }, nil, ""},
		"inherited":                      {func(o *object) { last(o).flags = inherited }, nil, ""},
		"administrators only":            {func(o *object) { o.list = o.list[:2] }, ErrServiceCannotWrite, "gives the service the rights 0x0"},
		"its own, but it may do nothing": {func(o *object) { o.owner = ServiceSID; o.list = o.list[:3] }, ErrServiceCannotWrite, "gives the service the rights 0x0"},
		"it may only read":               {func(o *object) { last(o).mask = readExecute }, ErrServiceCannotWrite, "gives the service the rights 0x1200a9"},
		"it may not remove it":           {func(o *object) { last(o).mask = modify &^ deleteIt }, ErrServiceCannotWrite, "gives the service"},
		"only for what is made in it":    {func(o *object) { last(o).flags = inheritOnly }, ErrServiceCannotWrite, "gives the service the rights 0x0"},
		"forbidden to the service":       {deny(ServiceSID), ErrServiceCannotWrite, "forbids " + ServiceSID},
		"forbidden to everybody":         {deny(everyoneSID), ErrServiceCannotWrite, "forbids " + everyoneSID},
		"forbidden to a person":          {deny(personSID), nil, ""},
		"others may write":               {func(o *object) { o.list = append(o.list, entry{mask: 2, sid: usersSID}) }, ErrRefused, usersSID},
		"a link":                         {func(o *object) { o.reparse = true }, ErrRefused, "a link"},
	} {
		o := made(ServiceWrites, false)
		c.change(&o)
		err := o.serviceCanWrite(ServiceSID)
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, c.err) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestJudgeUser: a file of the user who runs a command, once as a secret and
// once as something whose content is trusted.
func TestJudgeUser(t *testing.T) {
	add := func(sid string, mask uint32) func(*object) {
		return func(o *object) { o.list = append(o.list, entry{mask: mask, sid: sid}) }
	}
	owner := func(sid string) func(*object) { return func(o *object) { o.owner = sid } }
	const other = personSID + "7"
	for name, c := range map[string]struct {
		change          func(*object)
		secret, trusted string // empty: accepted
	}{
		"as it is":                 {func(*object) {}, "", ""},
		"of the system":            {owner(systemSID), "", ""},
		"of the administrators":    {owner(administratorsSID), "", ""},
		"of the service":           {owner(ServiceSID), "owner is", "owner is"},
		"of another person":        {owner(other), "owner is " + other, "owner is " + other},
		"service reads":            {add(ServiceSID, readExecute), "", ""},
		"service writes":           {add(ServiceSID, 2), ServiceSID, ServiceSID},
		"users read":               {add(usersSID, readExecute), usersSID, ""},
		"everyone reads, generic":  {add(everyoneSID, genericRead), everyoneSID, ""},
		"users write":              {add(usersSID, readExecute|2), usersSID, usersSID},
		"users add to it":          {add(usersSID, 4), usersSID, usersSID},
		"users remove it":          {add(usersSID, 0x10000), usersSID, usersSID},
		"users change rights":      {add(usersSID, 0x40000), usersSID, usersSID},
		"users take over":          {add(usersSID, 0x80000), usersSID, usersSID},
		"everyone writes, generic": {add(everyoneSID, genericWrite), everyoneSID, everyoneSID},
		"everyone, all, generic":   {add(everyoneSID, 0x10000000), everyoneSID, everyoneSID},
		"another person reads":     {add(other, 1), other, ""},
		"the owner has everything": {add(ownerRightsSID, fullAccess), "", ""},
		"denied to another person": {func(o *object) { o.list = append(o.list, entry{kind: denyEntry, mask: 1, sid: other}) }, "", ""},
		"unknown kind of entry":    {func(o *object) { o.list = append(o.list, entry{kind: 9}) }, "unknown kind", "unknown kind"},
		"no list":                  {func(o *object) { o.hasList, o.list = false, nil }, "no access list", "no access list"},
		"link":                     {func(o *object) { o.reparse = true }, "a link", "a link"},
		"second name":              {func(o *object) { o.links = 2 }, "2 names", "2 names"},
		"pipe or device":           {func(o *object) { o.disk = false }, "not a file on a disk", "not a file on a disk"},
		"directory":                {func(o *object) { o.dir = true }, "a directory", "a directory"},
	} {
		for othersRead, want := range map[bool]string{false: c.secret, true: c.trusted} {
			// As Windows makes it in the user's own folder.
			o := object{disk: true, links: 1, owner: personSID, hasList: true, list: []entry{
				{flags: inherited, mask: fullAccess, sid: systemSID},
				{flags: inherited, mask: fullAccess, sid: administratorsSID},
				{flags: inherited, mask: fullAccess, sid: personSID},
			}}
			c.change(&o)
			err := o.judgeUser(personSID, ServiceSID, othersRead)
			if want == "" && err != nil || want != "" && (!errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, others may read %t: %v", name, othersRead, err)
			}
		}
	}
}

// TestTrustedUser: the installed program trusts no file of the user who runs it,
// who can be the service.
func TestTrustedUser(t *testing.T) {
	for _, user := range []string{personSID, ServiceSID, systemSID, administratorsSID} {
		for name, c := range map[string]struct {
			owner string
			more  []entry
			ok    bool // in the installed program
		}{
			"an administrator's":       {administratorsSID, nil, true},
			"the system's":             {systemSID, nil, true},
			"everybody may read it":    {administratorsSID, []entry{{mask: readExecute, sid: usersSID}}, true},
			"the service may read it":  {administratorsSID, []entry{{mask: readExecute, sid: ServiceSID}}, true},
			"the user's":               {user, nil, adminOwns(user)},
			"the user may change it":   {administratorsSID, []entry{{mask: modify, sid: user}}, adminOwns(user)},
			"the service's":            {ServiceSID, nil, false},
			"the service may write it": {administratorsSID, []entry{{mask: modify, sid: ServiceSID}}, false},
		} {
			o := object{disk: true, links: 1, owner: c.owner, hasList: true, list: c.more}
			if err := o.judgeUser(trustedUser(user, false), ServiceSID, true); (err == nil) != c.ok {
				t.Errorf("run by %s, %s: %v", user, name, err)
			}
			if name == "the user's" {
				if err := o.judgeUser(trustedUser(user, true), ServiceSID, true); err != nil {
					t.Errorf("run by %s in development: %v", user, err)
				}
			}
		}
	}
}

// TestPrivate: a file as CreatePrivate asks for it, and what a directory or a file
// system can make of it.
func TestPrivate(t *testing.T) {
	for user, want := range map[string]int{personSID: 3, systemSID: 2, administratorsSID: 2} {
		if got := len(wantedPrivate(user)); got != want {
			t.Errorf("%s: %d entries, want %d", user, got, want)
		}
	}
	for name, c := range map[string]struct {
		user   string
		change func(*object)
		want   string // empty: accepted
	}{
		"as it is":            {personSID, func(*object) {}, ""},
		"made by the system":  {systemSID, func(*object) {}, ""},
		"of administrators":   {personSID, func(o *object) { o.owner = administratorsSID }, ""},
		"of somebody else":    {personSID, func(o *object) { o.owner = personSID + "7" }, "owner is"},
		"users read":          {personSID, func(o *object) { o.list = append(o.list, entry{mask: readExecute, sid: usersSID}) }, usersSID},
		"the service reads":   {personSID, func(o *object) { o.list = append(o.list, entry{mask: readExecute, sid: ServiceSID}) }, ServiceSID},
		"inherits":            {personSID, func(o *object) { o.protected = false }, "from the directory above"},
		"not all of the list": {personSID, func(o *object) { o.list = o.list[:2] }, "2 entries, not 3"},
		"no list, as on FAT":  {personSID, func(o *object) { o.hasList, o.list = false, nil }, "no access list"},
		"a directory":         {personSID, func(o *object) { o.dir = true }, "a directory"},
		"a link":              {personSID, func(o *object) { o.reparse = true }, "a link"},
	} {
		o := object{disk: true, links: 1, owner: c.user, hasList: true, protected: true, list: wantedPrivate(c.user)}
		c.change(&o)
		err := o.private(c.user)
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestKindOf: whose directory it is, tried in this order.
func TestKindOf(t *testing.T) {
	const other = personSID + "7"
	of := func(owner string, list ...entry) object {
		return object{disk: true, dir: true, links: 1, owner: owner, hasList: true, list: append([]entry{
			{flags: inheritToAll, mask: fullAccess, sid: systemSID}, {flags: inheritToAll, mask: fullAccess, sid: administratorsSID},
		}, list...)}
	}
	all := func(sid string) entry { return entry{flags: inheritToAll, mask: fullAccess, sid: sid} }
	mine := of(personSID, all(personSID))
	link, file := mine, mine
	link.reparse, file.dir = true, false
	for name, c := range map[string]struct {
		o    object
		user string
		own  bool
		want kind
		no   string // the refusal
	}{
		"set up by an administrator":        {made(ServiceReads, true), personSID, true, setupKind, ""},
		"nobody else has a right":           {of(systemSID), personSID, true, setupKind, ""},
		"state":                             {made(ServiceWrites, true), personSID, true, stateKind, ""},
		"state, for the service":            {made(ServiceWrites, true), ServiceSID, true, stateKind, ""},
		"state, installed":                  {made(ServiceWrites, true), ServiceSID, false, stateKind, ""},
		"of the user":                       {mine, personSID, true, ownKind, ""},
		"of the user, administrators own":   {of(administratorsSID, all(personSID)), personSID, true, ownKind, ""},
		"of the user, installed":            {mine, personSID, false, 0, "owner is " + personSID},
		"of the service, which runs":        {of(ServiceSID, all(ServiceSID)), ServiceSID, true, 0, ServiceSID},
		"of another person":                 {of(other, all(other)), personSID, true, 0, "owner is " + other},
		"another person may read":           {of(personSID, all(personSID), entry{flags: inheritToAll, mask: 1, sid: other}), personSID, true, 0, "as one of the user"},
		"the service may read, of the user": {of(personSID, all(personSID), entry{flags: inheritToAll, mask: readExecute, sid: ServiceSID}), personSID, true, 0, ServiceSID},
		"who makes a file gets all rights":  {of(personSID, all(personSID), entry{flags: inheritToAll | inheritOnly, mask: fullAccess, sid: "S-1-3-0"}), personSID, true, 0, "S-1-3-0"},
		"link":                              {link, personSID, true, 0, "a link"},
		"file":                              {file, personSID, true, 0, "not a directory"},
	} {
		got, err := c.o.kindOf(ServiceSID, c.user, c.own)
		if c.no == "" && (err != nil || got != c.want) || c.no != "" && (!errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.no)) {
			t.Errorf("%s: kind %d, %v", name, got, err)
		}
	}
}

func TestExact(t *testing.T) {
	for name, change := range map[string]func(*object){
		"inherits from above":                  func(o *object) { o.protected = false },
		"one entry less":                       func(o *object) { o.list = o.list[:3] },
		"one entry twice":                      func(o *object) { o.list = append(o.list, o.list[0]) },
		"another entry":                        func(o *object) { o.list[3] = entry{kind: denyEntry, mask: 1, sid: personSID} },
		"fewer rights":                         func(o *object) { o.list[2].mask = 1 },
		"not inherited below":                  func(o *object) { o.list[4].flags = 0 },
		"the service may remove the directory": func(o *object) { o.list[3].mask = modify },
	} {
		o := made(ServiceWrites, true)
		o.list = slices.Clone(o.list)
		change(&o)
		if err := o.exact(ServiceWrites, ServiceSID); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if o := made(ServiceReads, true); o.exact(ServiceWrites, ServiceSID) == nil {
		t.Error("the list of the other rule was accepted")
	}
}

func TestOwnFile(t *testing.T) {
	own := func() object {
		o := made(ServiceWrites, false)
		o.owner, o.protected = ServiceSID, false
		for i := range o.list {
			o.list[i].flags = inherited
		}
		return o
	}
	if err := own().ownFile(ServiceSID); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*object){
		"of an administrator":    func(o *object) { o.owner = administratorsSID },
		"directory":              func(o *object) { o.dir = true },
		"link":                   func(o *object) { o.reparse = true },
		"no entry for the owner": func(o *object) { o.list = slices.Delete(o.list, 2, 3) },
		"not inherited":          func(o *object) { o.list[2].flags = 0 },
		"for others too":         func(o *object) { o.list = append(o.list, entry{sid: usersSID, mask: 1}) },
		"default of a process": func(o *object) {
			o.list = []entry{{mask: fullAccess, sid: ServiceSID}, {mask: fullAccess, sid: systemSID}}
		},
	} {
		o := own()
		change(&o)
		if err := o.ownFile(ServiceSID); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSDDL(t *testing.T) {
	want := "O:S-1-5-32-544D:P(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1f01ff;;;S-1-5-32-544)" +
		"(A;OICI;0x20000;;;S-1-3-4)(A;OICI;0x1200a9;;;S-1-5-80-1)"
	if got := sddl(administratorsSID, wanted(ServiceReads, true, "S-1-5-80-1")); got != want {
		t.Errorf("directory: %s", got)
	}
	want = "O:S-1-5-80-1D:P(A;;0x1f01ff;;;S-1-5-18)(A;;0x1f01ff;;;S-1-5-32-544)" +
		"(A;;0x20000;;;S-1-3-4)(A;;0x1301bf;;;S-1-5-80-1)"
	if got := sddl("S-1-5-80-1", wanted(ServiceWrites, false, "S-1-5-80-1")); got != want {
		t.Errorf("file: %s", got)
	}
	want = "O:S-1-5-32-544D:P(A;OICI;0x1f01ff;;;S-1-5-18)(A;OICI;0x1f01ff;;;S-1-5-32-544)(A;OICI;0x20000;;;S-1-3-4)" +
		"(A;;0x1201bf;;;S-1-5-80-1)(A;OICIIO;0x1301bf;;;S-1-5-80-1)"
	if got := sddl(administratorsSID, wanted(ServiceWrites, true, "S-1-5-80-1")); got != want {
		t.Errorf("directory of the service: %s", got)
	}
}

func TestMaker(t *testing.T) {
	for name, c := range map[string]struct {
		change func(o *object)
		want   Maker
	}{
		"an administrator's":     {func(*object) {}, Administrator},
		"the system's":           {func(o *object) { o.owner = systemSID }, Administrator},
		"the service's":          {func(o *object) { o.owner = ServiceSID }, SomebodyElse},
		"a person's":             {func(o *object) { o.owner = personSID }, SomebodyElse},
		"the service may write":  {func(o *object) { o.list = wanted(ServiceWrites, false, ServiceSID) }, Changeable},
		"everybody may write":    {func(o *object) { o.list = append(o.list, entry{mask: modify, sid: everyoneSID}) }, Changeable},
		"without an access list": {func(o *object) { o.hasList = false }, Changeable},
	} {
		o := made(ServiceReads, false)
		c.change(&o)
		if got := o.maker(o.judge(ServiceReads, ServiceSID)); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
