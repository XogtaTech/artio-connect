// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
)

func nopOpen(context.Context, connect.Config) (connect.Source, error) {
	return nil, errors.New("not for reading")
}

func panics(f func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg, _ = p.(string)
			if msg == "" {
				msg = "panicked"
			}
		}
	}()
	f()

	return ""
}

// A malformed registration fails at init, where the connector's author is
// looking, rather than as an unknown kind in somebody's contract later.
func TestRegisterRefusesAMalformedRegistration(t *testing.T) {
	for _, tc := range []struct {
		name string
		reg  connect.Registration
		want string
	}{
		{"no kind", connect.Registration{Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"upper case", connect.Registration{Kind: "Hana", Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"a leading digit", connect.Registration{Kind: "1x", Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"a space", connect.Registration{Kind: "my kind", Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"a dot", connect.Registration{Kind: "a.b", Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"a leading dash", connect.Registration{Kind: "-a", Open: nopOpen, Describe: "x"}, "is not a lowercase letter"},
		{"no Open", connect.Registration{Kind: "reg-noopen", Describe: "x"}, "no Open"},
		{"no Describe", connect.Registration{Kind: "reg-nodescribe", Open: nopOpen}, "no Describe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := panics(func() { connect.Register(tc.reg) })
			if !strings.Contains(got, tc.want) {
				t.Errorf("Register(%+v): panic %q, want one containing %q", tc.reg.Kind, got, tc.want)
			}
		})
	}
}

func TestRegisterAcceptsPlainKinds(t *testing.T) {
	for _, kind := range []string{"r", "reg-plain_2", "regplain"} {
		if got := panics(func() { connect.Register(connect.Registration{Kind: kind, Open: nopOpen, Describe: "x"}) }); got != "" {
			t.Errorf("%q was refused: %s", kind, got)
		}
		if _, err := connect.Lookup(kind); err != nil {
			t.Errorf("%q registered but cannot be found: %v", kind, err)
		}
	}
}

func TestRegisterRefusesADuplicateKind(t *testing.T) {
	connect.Register(connect.Registration{Kind: "reg-dup", Open: nopOpen, Describe: "first"})
	got := panics(func() { connect.Register(connect.Registration{Kind: "reg-dup", Open: nopOpen, Describe: "second"}) })
	if !strings.Contains(got, "two connectors registered as reg-dup") {
		t.Errorf("a duplicate kind: %q", got)
	}
	if r, _ := connect.Lookup("reg-dup"); r.Describe != "first" {
		t.Errorf("the duplicate replaced the original: %q", r.Describe)
	}
}

func TestLookupOfAnUnknownKindNamesWhatThereIs(t *testing.T) {
	connect.Register(connect.Registration{Kind: "reg-known", Open: nopOpen, Describe: "x"})
	_, err := connect.Lookup("reg-unknown")
	if err == nil || !strings.Contains(err.Error(), "reg-known") {
		t.Errorf("want an error listing what this build has, got %v", err)
	}
}

func TestKindsAndRegisteredAreSortedAndAgree(t *testing.T) {
	kinds := connect.Kinds()
	if !slices.IsSorted(kinds) {
		t.Errorf("Kinds is not sorted: %v", kinds)
	}
	regs := connect.Registered()
	if len(regs) != len(kinds) {
		t.Fatalf("%d registrations for %d kinds", len(regs), len(kinds))
	}
	for i, r := range regs {
		if r.Kind != kinds[i] {
			t.Errorf("Registered()[%d] is %q, Kinds()[%d] is %q", i, r.Kind, i, kinds[i])
		}
	}
}

func TestResolveCredential(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("vault: permission denied")
	for _, tc := range []struct {
		name    string
		cred    func(context.Context) (string, error)
		want    string
		wantErr error
	}{
		{"nil means none", nil, "", connect.ErrNoCredential},
		{"empty means none", func(context.Context) (string, error) { return "", nil }, "", connect.ErrNoCredential},
		{"the platform's error is kept", func(context.Context) (string, error) { return "", refused }, "", refused},
		{"a secret", func(context.Context) (string, error) { return "s", nil }, "s", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := connect.Config{Credential: tc.cred}.ResolveCredential(ctx)
			if got != tc.want || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Errorf("got (%q, %v), want (%q, %v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
