// SPDX-License-Identifier: Apache-2.0

package process

import (
	"os"
	"runtime"
	"sort"
	"strings"
)

// EnvPrefix is the prefix of the environment variables a platform passes on
// to every connector it runs, beyond the fixed few in childEnv. An operator
// sets ARTIO_CONNECTOR_SOMETHING for a connector that needs it.
const EnvPrefix = "ARTIO_CONNECTOR_"

// passed are the variables a connector gets from the platform's
// environment, by name. Everything else is withheld.
//
// The platform's environment is the wrong thing to hand a program somebody
// else wrote: it holds the platform's own credentials — the DSN of the
// current read among them, on Artio — and a connector that dumped its
// environment into a log would publish them. What is passed is what an
// ordinary program needs to find its tools, a temporary directory, its
// locale, its time zone, the system's certificates and the network's proxy.
var passed = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ", "LANG", "LANGUAGE",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}

// passedWindows are what a Windows program needs as well: without
// SYSTEMROOT, for one, Go's own networking fails to start.
var passedWindows = []string{
	"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "APPDATA",
	"LOCALAPPDATA", "PROGRAMDATA", "PATHEXT", "COMSPEC", "NUMBER_OF_PROCESSORS",
}

// childEnv is the environment a connector runs with: the variables named in
// passed, every LC_* locale variable, and every variable starting with
// EnvPrefix, taken from environ. Sorted, so that what a connector saw is easy
// to compare between runs.
func childEnv(environ []string) []string {
	names := map[string]bool{}
	for _, n := range passed {
		names[n] = true
	}
	windows := runtime.GOOS == "windows"
	if windows {
		for _, n := range passedWindows {
			names[n] = true
		}
	}
	var out []string
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		key := name
		if windows {
			// Windows names are case-insensitive: Path is PATH.
			key = strings.ToUpper(name)
		}
		if names[key] || strings.HasPrefix(name, "LC_") || strings.HasPrefix(key, EnvPrefix) {
			out = append(out, kv)
		}
	}
	sort.Strings(out)

	return out
}

func platformEnv() []string { return childEnv(os.Environ()) }
