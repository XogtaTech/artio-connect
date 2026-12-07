// SPDX-License-Identifier: Apache-2.0

package connect

import "time"

// SetPatience shortens how long the suite waits for a stuck connector, so the
// suite's own tests of a hang take milliseconds rather than seconds.
func SetPatience(d time.Duration) (restore func()) {
	old := patience
	patience = d

	return func() { patience = old }
}

// Sentinel is the secret the suite substitutes, for the test that checks the
// suite notices it leaking.
const Sentinel = sentinel
