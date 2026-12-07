// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// redacted is what a credential becomes in anything the platform forwards.
const redacted = "[redacted]"

// secretForms is every spelling of a secret that a connector's output might
// carry: as written, and as URL query, URL path, URL userinfo, JSON and Go
// quoting would escape it. A scrubber that looks only for the plain form
// misses the password a driver echoed inside a connection URL — the leak
// connect.Verify's sentinel was designed to find.
//
// Longest first, so that a form containing another is replaced whole.
func secretForms(secret string) []string {
	if secret == "" {
		return nil
	}
	userinfo := strings.TrimPrefix(url.UserPassword("", secret).String(), ":")
	userinfo = strings.TrimSuffix(userinfo, "@")
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(secret)
	jsHTML, _ := json.Marshal(secret)
	candidates := []string{
		secret,
		url.QueryEscape(secret),
		url.PathEscape(secret),
		userinfo,
		inner(strings.TrimSuffix(js.String(), "\n")),
		inner(string(jsHTML)),
		inner(strconv.Quote(secret)),
		inner(strconv.QuoteToASCII(secret)),
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range candidates {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })

	return out
}

// inner strips the quotes a quoting function put around its result. Not
// strings.Trim, which would also take a quote that ends the secret itself.
func inner(quoted string) string {
	if len(quoted) < 2 {
		return ""
	}

	return quoted[1 : len(quoted)-1]
}

// scrubber removes one secret, in all its forms, from text.
type scrubber struct {
	forms  []string
	maxLen int
}

func newScrubber(secret string) scrubber {
	s := scrubber{forms: secretForms(secret)}
	for _, f := range s.forms {
		if len(f) > s.maxLen {
			s.maxLen = len(f)
		}
	}

	return s
}

// scrub returns text without the secret, and whether it had to remove it.
func (s scrubber) scrub(text string) (string, bool) {
	found := false
	for _, f := range s.forms {
		if strings.Contains(text, f) {
			found = true
			text = strings.ReplaceAll(text, f, redacted)
		}
	}

	return text, found
}

// logMu serialises the lines every connector forwards, so that two
// connectors logging at once interleave by line rather than by byte.
var logMu sync.Mutex

// logOutput is where connectors' stderr goes. A variable so that the
// package's tests can read what was forwarded.
var logOutput io.Writer = os.Stderr

// maxLogLine is how much of a line without a newline the forwarder holds
// before passing it on: enough for any log line, bounded so a connector that
// writes megabytes without a newline cannot make the platform hold them.
const maxLogLine = 64 << 10

// logWriter is a connector's stderr: it forwards each line to logOutput with
// the connector's name in front and the credential removed, and remembers
// whether it had to remove it.
//
// The platform never parses what a connector logs — it is for people — but it
// does read it for the secret, because a connector that logs its password has
// broken the contract (Config.Credential) and its output is refused: see
// source.leakErr.
type logWriter struct {
	prefix string
	scrub  scrubber
	leaked atomic.Bool
	buf    []byte // a partial line; written to by one goroutine (os/exec's copier)
}

func newLogWriter(prefix string, scrub scrubber) *logWriter {
	return &logWriter{prefix: prefix, scrub: scrub}
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.emit(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > maxLogLine {
		// Pass on all but a tail long enough to hold the start of a secret
		// that the next write completes. The head is scrubbed together with
		// the tail first, so a secret that straddles the cut is found whole
		// or, if only its start has arrived, kept back with the tail.
		text, found := w.scrub.scrub(string(w.buf))
		if found {
			w.leaked.Store(true)
		}
		keep := w.scrub.maxLen
		if keep > len(text) {
			keep = len(text)
		}
		w.forward(text[:len(text)-keep])
		w.buf = append(w.buf[:0], text[len(text)-keep:]...)
	}
	if len(w.buf) == 0 {
		w.buf = nil // let a large one go
	}

	return len(p), nil
}

// flush forwards a last line that had no newline. Called once the connector
// has exited.
func (w *logWriter) flush() {
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = nil
	}
}

func (w *logWriter) emit(line string) {
	text, found := w.scrub.scrub(line)
	if found {
		w.leaked.Store(true)
	}
	w.forward(text)
}

func (w *logWriter) forward(text string) {
	if text == "" {
		return
	}
	logMu.Lock()
	defer logMu.Unlock()
	_, _ = io.WriteString(logOutput, w.prefix+text+"\n")
}
