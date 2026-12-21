// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"errors"
	"fmt"
	"strings"
)

// Transport is how a connector reaches its source for a read — encrypted
// and verified, or weaker — as the connector reports it on its Plan, with
// the settings that chose it. A platform records it as the read's evidence,
// beside Plan.Consistency and Plan.Snapshot, so that a read made over a
// weakened transport says so in the record, not only in a log line.
//
// Reporting it is optional. A connector that does not (Plan.Transport nil,
// a connector without Plan, a v1 connector) reads as TransportUnreported —
// never as verified; Plan.ReportedTransport gives that answer.
type Transport struct {
	// Value names the transport: one of the Transport constants below, or
	// another short name for a transport they do not describe. Required;
	// never TransportUnreported, which is the platform's name for a
	// transport the connector did not report.
	Value string `json:"value"`

	// Settings are the connector's own settings that chose the transport,
	// as its documentation names them — "options.tls_skip_verify" — every
	// one when several did. Empty when the connector's default chose it.
	Settings []string `json:"settings,omitempty"`

	// Note is a sentence for a person reading the evidence: what the
	// transport means for this read, the host it reaches. Never a
	// credential.
	Note string `json:"note,omitempty"`
}

// Well-known transports, strongest first. A connector names the one it
// uses; a platform shows any it does not know as given.
const (
	// TransportTLSVerified: TLS, the server's certificate verified against
	// trusted roots and its name, revocation checked as the connector's
	// TLS stack does by default.
	TransportTLSVerified = "tls-verified"

	// TransportTLSVerifiedOCSPNotContacted: TLS with the certificate
	// verified, but OCSP responders are not asked whether it is revoked
	// (a stapled answer, when the server sends one, is still checked).
	TransportTLSVerifiedOCSPNotContacted = "tls-verified-ocsp-endpoints-not-contacted"

	// TransportTLSVerifiedRevocationUnchecked: TLS with the certificate
	// verified, and no check of whether it is revoked.
	TransportTLSVerifiedRevocationUnchecked = "tls-verified-revocation-unchecked"

	// TransportTLSUnverified: TLS without verifying the server's
	// certificate: encrypted, to whoever answers.
	TransportTLSUnverified = "tls-unverified"

	// TransportPlaintext: no encryption; rows and credentials cross the
	// network as they are.
	TransportPlaintext = "plaintext"

	// TransportUnreported is what a platform records when the connector
	// reported no transport. A connector never reports it.
	TransportUnreported = "unreported"
)

// Verified reports whether the transport is TransportTLSVerified: TLS with
// nothing about the server's identity left unchecked. Any other value —
// a weaker one, an unknown one, TransportUnreported — is not.
func (t Transport) Verified() bool { return t.Value == TransportTLSVerified }

// ReportedTransport is the transport the plan reports, or, when the
// connector reported none, one whose Value is TransportUnreported. It is
// what a platform records as the read's transport.
func (p Plan) ReportedTransport() Transport {
	if p.Transport == nil {
		return Transport{Value: TransportUnreported}
	}
	t := *p.Transport
	t.Settings = append([]string(nil), t.Settings...)

	return t
}

// checkTransport holds a reported transport to its documentation: a
// value, not the platform's word for none, and no empty setting names.
func checkTransport(t *Transport) error {
	if t == nil {
		return nil
	}
	switch t.Value {
	case "":
		return errors.New("the plan reports a transport with no value; leave Transport nil to report none")
	case TransportUnreported:
		return fmt.Errorf("the plan reports transport %q, which is the platform's name for none; leave Transport nil",
			TransportUnreported)
	}
	if strings.ContainsAny(t.Value, " \t\r\n") {
		return fmt.Errorf("the plan reports transport %q; a transport is a short name without spaces", t.Value)
	}
	for _, s := range t.Settings {
		if strings.TrimSpace(s) == "" {
			return errors.New("the plan names an empty setting as choosing its transport")
		}
	}

	return nil
}
