// SPDX-License-Identifier: Apache-2.0

package example_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/example"
)

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f.tsv")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func fixtures(t *testing.T) []connect.Fixture {
	return []connect.Fixture{
		{
			Name:   "ordinary rows",
			Config: connect.Config{Kind: "tsv", Location: write(t, "id\tcity\n1\tLondon\n2\tLeeds\n")},
			Want: []connect.Row{
				{Values: []string{"1", "London"}},
				{Values: []string{"2", "Leeds"}},
			},
		},
		{
			Name:   "a header and nothing else",
			Config: connect.Config{Kind: "tsv", Location: write(t, "id\tcity\n")},
			Want:   nil,
		},
		{
			// The case the present slice exists for. A short line means the
			// trailing column was not provided; an explicit empty field means
			// it was provided and is blank. Downstream those are a NULL and an
			// empty string, and a connector that collapses them has decided
			// something the contract was supposed to decide.
			Name:   "absent is not empty",
			Config: connect.Config{Kind: "tsv", Location: write(t, "id\tcity\n1\t\n2\n")},
			Want: []connect.Row{
				{Values: []string{"1", ""}, Present: []bool{true, true}},
				{Values: []string{"2", ""}, Present: []bool{true, false}},
			},
		},
	}
}

// The suite is the test. A connector's own assertions are about its format;
// these are about whether it behaves like every other connector in the cases
// nobody demonstrates.
func TestConformance(t *testing.T) {
	connect.VerifyRegistration(t, "tsv", fixtures(t)...)
}

// A line wider than the header is an error, and the error sticks: the row
// is not loaded with its last field quietly dropped, and the read does not
// carry on as though it were whole.
func TestAWideLineIsAnErrorThatSticks(t *testing.T) {
	src, err := example.Open(context.Background(),
		connect.Config{Location: write(t, "id\tcity\n1\tLondon\n2\tLeeds\textra\n3\tYork\n")})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, _, err := src.Next(); err != nil {
		t.Fatalf("first row: %v", err)
	}
	_, _, err = src.Next()
	if err == nil || err == io.EOF || !strings.Contains(err.Error(), "3 fields for 2 columns") {
		t.Fatalf("a wide line: got %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, _, again := src.Next(); again == nil || again == io.EOF {
			t.Fatalf("after the error, Next returned %v; the error must stick", again)
		}
	}
}

func TestARepeatedHeaderIsRefused(t *testing.T) {
	_, err := example.Open(context.Background(), connect.Config{Location: write(t, "id\tid\n1\t2\n")})
	if err == nil {
		t.Fatal("a header naming a column twice was accepted")
	}
}

func TestAnUnknownOptionIsRefused(t *testing.T) {
	_, err := example.Open(context.Background(), connect.Config{
		Location: write(t, "id\n1\n"), Options: map[string]string{"delimiter": ","}})
	if err == nil {
		t.Fatal("an option the connector does not take was ignored")
	}
}
