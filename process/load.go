// SPDX-License-Identifier: Apache-2.0

package process

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// Protocol is the major version of the process protocol this package
// speaks. A platform refuses an executable that reports another; see
// PROTOCOL.md for how the protocol evolves within a version.
const Protocol = 1

// ExecutablePrefix starts the name of every connector executable. A platform
// looks only at files in its connectors directory whose names start with it
// — artio-connector-mongodb, say — and never on PATH.
const ExecutablePrefix = "artio-connector-"

// A Connector is one kind an executable provides: the Registration a
// platform uses, made of calls to the executable, and where it came from.
type Connector struct {
	connect.Registration

	// Path is the executable, absolute.
	Path string

	// Sandbox is what every run of the executable is confined by, decided
	// at load: the mode, the kernel's Landlock ABI, and each restriction not
	// enforced. A platform records it in its run evidence.
	Sandbox SandboxReport

	// V2, when not nil, is the kind's native v2 side, read over process
	// protocol 2: the executable's describe offered protocol 2 and a v2
	// entry for the kind. RegisterDir gives it to connectv2.Upgrade, so a v2
	// platform reads the kind natively; a v1 platform never looks at it.
	V2 *connectv2.Registration
}

// describeTimeout bounds `<exe> describe`. It is a few lines of JSON; an
// executable that takes longer is broken, and a platform that waited for it
// would not start.
var describeTimeout = 10 * time.Second

// executableName matches what a platform loads: the prefix, then a name of
// the characters a kind may have. A file with a dot in its name — a README,
// a checksum, a half-finished download — is not a candidate.
var executableName = regexp.MustCompile(`^` + regexp.QuoteMeta(ExecutablePrefix) + `[a-z0-9][a-z0-9_-]*$`)

var validKind = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

// Load finds the connector executables in dir and asks each what it
// provides, without registering anything.
//
// It considers the files whose names start with ExecutablePrefix followed by
// lowercase letters, digits, '-' and '_' (on Windows, ending in .exe as
// well), and ignores every other file. A candidate that is not an executable
// file, that does not answer describe within ten seconds, or that answers
// something other than protocol 1, is an error naming it; so is a kind two
// executables both provide. Errors are collected, so that one run of a
// platform reports every broken executable rather than the first.
//
// A directory that does not exist holds no connectors: a platform with none
// installed has not made it. Any other failure to read it is an error.
//
// How the executables are run — signatures, the sandbox — is OptionsFromEnv's;
// a variable it cannot read is an error, and nothing is run.
func Load(dir string) ([]Connector, error) {
	opts, err := OptionsFromEnv()
	if err != nil {
		return nil, err
	}

	return LoadWith(dir, opts)
}

// LoadWith is Load with the options given rather than read from the
// environment.
//
// With trusted keys, a candidate without a valid signature by one of them is
// an error before it is executed — not even asked to describe itself — and is
// not among the connectors returned. Each
// executable's sandbox is planned here, and a line saying what it gets is
// written to the platform's log. Options with a negative limit are refused
// with ErrNegativeLimit before the directory is read.
func LoadWith(dir string, opts Options) ([]Connector, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(abs)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("connectors directory: %w", err)
	}

	var (
		found []Connector
		errs  []error
		from  = map[string]string{} // kind -> executable
	)
	for _, e := range entries {
		name := e.Name()
		if runtime.GOOS == "windows" {
			if !strings.HasSuffix(strings.ToLower(name), ".exe") {
				continue
			}
			name = name[:len(name)-len(".exe")]
		}
		if !executableName.MatchString(name) {
			continue
		}
		path := filepath.Join(abs, e.Name())
		if err := checkExecutable(path); err != nil {
			errs = append(errs, err)
			continue
		}
		x, err := prepare(path, opts)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		conns, err := describe(x)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, c := range conns {
			if other, dup := from[c.Kind]; dup {
				errs = append(errs, fmt.Errorf("connector %q is provided by both %s and %s; remove one",
					c.Kind, other, path))
				continue
			}
			from[c.Kind] = path
			found = append(found, c)
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Kind < found[j].Kind })

	return found, errors.Join(errs...)
}

// checkExecutable refuses a candidate that cannot be run. An executable
// installed without its execute bit is the commonest way to get this wrong,
// and ignoring it would leave a person reading "no connector for mongodb"
// with the file in front of them.
func checkExecutable(path string) error {
	info, err := os.Stat(path) // follows a symbolic link, as running it would
	if err != nil {
		return fmt.Errorf("connector %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("connector %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("connector %s is not executable (chmod +x it, or remove it)", path)
	}

	return nil
}

// describe runs `<exe> describe` and makes a Registration of each kind it
// reports.
func describe(x *executable) ([]Connector, error) {
	ctx, cancel := context.WithTimeout(context.Background(), describeTimeout)
	defer cancel()
	path := x.path
	name := filepath.Base(path)
	out, err := runOnce(ctx, x, "describe", name, nil, scrubber{})
	if err != nil {
		return nil, fmt.Errorf("connector %s: describe: %w", path, err)
	}
	var reply describeReply
	if err := json.Unmarshal(out, &reply); err != nil {
		return nil, fmt.Errorf("connector %s: describe printed something other than protocol JSON: %w", path, err)
	}
	if reply.Protocol == nil {
		return nil, fmt.Errorf("connector %s: describe names no protocol version", path)
	}
	if *reply.Protocol != Protocol {
		return nil, fmt.Errorf("connector %s speaks process protocol %d; this platform speaks %d",
			path, *reply.Protocol, Protocol)
	}
	if len(reply.Connectors) == 0 {
		return nil, fmt.Errorf("connector %s: describe lists no connectors", path)
	}
	seen := map[string]bool{}
	var out2 []Connector
	for _, d := range reply.Connectors {
		if !validKind.MatchString(d.Kind) {
			return nil, fmt.Errorf("connector %s: kind %q is not a lowercase letter followed by "+
				"lowercase letters, digits, '-' or '_'", path, d.Kind)
		}
		if strings.TrimSpace(d.Describe) == "" {
			return nil, fmt.Errorf("connector %s: kind %s has no description", path, d.Kind)
		}
		if seen[d.Kind] {
			return nil, fmt.Errorf("connector %s lists kind %s twice", path, d.Kind)
		}
		seen[d.Kind] = true
		c := Connector{Registration: registration(x, d), Path: path, Sandbox: x.report}
		if d.V2 != nil && speaks(reply.Protocols, Protocol2) {
			r2 := registration2(x, d, c.Registration)
			c.V2 = &r2
		}
		out2 = append(out2, c)
	}

	return out2, nil
}

func speaks(versions []int, v int) bool {
	for _, x := range versions {
		if x == v {
			return true
		}
	}

	return false
}

func registration(x *executable, d describeEntry) connect.Registration {
	e := external{x: x, kind: d.Kind}
	r := connect.Registration{Kind: d.Kind, Describe: d.Describe, Open: e.open}
	if d.Tables {
		r.Tables = e.tables
	}
	if d.Keys {
		r.Keys = e.keys
	}

	return r
}

var (
	externalMu sync.Mutex
	externals  = map[string]string{} // kind -> executable, for every kind RegisterDir registered
)

// RegisterDir loads the connector executables in dir (see Load) and
// registers each kind they provide with connect.Register, so that
// connect.Lookup finds them beside the connectors compiled into the program.
// It returns what it registered.
//
// A kind whose executable speaks process protocol 2 and gives it a v2 entry
// also gets its native v2 side (Connector.V2) through connectv2.Upgrade, so
// that connectv2.Lookup reads it over protocol 2 rather than adapting its v1
// rows. connect.Lookup is unaffected: a v1 platform reads every kind over
// protocol 1 exactly as before.
//
// It registers all or nothing. A kind already registered — compiled into
// the program, or provided by an executable an earlier call registered — is
// an error naming both, and so is anything Load refuses; in either case
// nothing from dir is registered. Call it once at startup.
//
// Signatures and the sandbox are as Load's: OptionsFromEnv.
func RegisterDir(dir string) ([]Connector, error) {
	opts, err := OptionsFromEnv()
	if err != nil {
		return nil, err
	}

	return RegisterDirWith(dir, opts)
}

// RegisterDirWith is RegisterDir with the options given rather than read
// from the environment.
func RegisterDirWith(dir string, opts Options) ([]Connector, error) {
	found, err := LoadWith(dir, opts)
	if err != nil {
		return nil, err
	}
	externalMu.Lock()
	defer externalMu.Unlock()
	var errs []error
	for _, c := range found {
		if _, err := connect.Lookup(c.Kind); err != nil {
			continue
		}
		if other, ok := externals[c.Kind]; ok {
			errs = append(errs, fmt.Errorf("connector %q from %s is already registered from %s",
				c.Kind, c.Path, other))
		} else {
			errs = append(errs, fmt.Errorf("connector %q from %s is already compiled into this "+
				"program; remove the executable or the compiled-in connector", c.Kind, c.Path))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	for i, c := range found {
		if err := register(c.Registration); err != nil {
			// Only a registration racing this one gets here: Lookup said the
			// kind was free a moment ago. The ones before it stay registered;
			// connect has no way to take one back.
			return found[:i], fmt.Errorf("connector %q from %s: %w", c.Kind, c.Path, err)
		}
		externals[c.Kind] = c.Path
		if c.V2 != nil {
			if err := connectv2.Upgrade(*c.V2); err != nil {
				return found[:i+1], fmt.Errorf("connector %q from %s: %w", c.Kind, c.Path, err)
			}
		}
	}

	return found, nil
}

// register is connect.Register with its panic made an error.
func register(r connect.Registration) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%v", p)
		}
	}()
	connect.Register(r)

	return nil
}
