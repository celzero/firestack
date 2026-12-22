// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dnsx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/miekg/dns"
)

func TestWritePrefixedLargePayload(t *testing.T) {
	payload := bytes.Repeat([]byte{0xa5}, 2736)
	var dst bytes.Buffer

	written, err := writePrefixed(&dst, payload, len(payload))
	if err != nil {
		t.Fatalf("writePrefixed() error = %v", err)
	}
	if written != len(payload) {
		t.Fatalf("writePrefixed() wrote %d payload bytes; want %d", written, len(payload))
	}

	got := dst.Bytes()
	if len(got) != len(payload)+2 {
		t.Fatalf("framed length = %d; want %d", len(got), len(payload)+2)
	}
	if prefix := int(binary.BigEndian.Uint16(got[:2])); prefix != len(payload) {
		t.Fatalf("length prefix = %d; want %d", prefix, len(payload))
	}
	if !bytes.Equal(got[2:], payload) {
		t.Fatal("framed payload does not match input")
	}
}

func TestWritePrefixedRejectsInvalidLength(t *testing.T) {
	for _, length := range []int{-1, 4, 0x10000} {
		t.Run(fmt.Sprintf("length_%d", length), func(t *testing.T) {
			var dst bytes.Buffer
			if _, err := writePrefixed(&dst, []byte{1, 2, 3}, length); err == nil {
				t.Fatalf("writePrefixed() with length %d succeeded; want error", length)
			}
			if dst.Len() != 0 {
				t.Fatalf("writer received %d bytes for invalid length", dst.Len())
			}
		})
	}
}

type mockFwdListener struct {
	x.DNSListener
}

func (m *mockFwdListener) OnPrequery(_, _, _, _ string, _ int) *x.DomainOpts {
	return &x.DomainOpts{}
}

func (m *mockFwdListener) OnQuery(_, _, _, _ string, _ int) *x.DNSOpts {
	return &x.DNSOpts{TIDCSV: "t1", UID: "1000"}
}

func (m *mockFwdListener) OnUpstreamAnswer(_, _ string, _ *x.DNSSummary, _ *x.DNSOpts, _ string) *x.DNSOpts {
	return nil
}

type mockFwdTransport struct {
	Transport
	id     string
	ans    *dns.Msg
	err    error
	status int32
}

func (m *mockFwdTransport) ID() string          { return m.id }
func (m *mockFwdTransport) Type() string        { return DOT }
func (m *mockFwdTransport) GetAddr() string     { return "1.1.1.1:853" }
func (m *mockFwdTransport) Status() int32       { return m.status }
func (m *mockFwdTransport) P50() int64          { return 0 }
func (m *mockFwdTransport) Stop() error         { return nil }
func (m *mockFwdTransport) Refresh() (string, error) { return "", nil }
func (m *mockFwdTransport) Query(_ string, q *dns.Msg, smm *x.DNSSummary) (*dns.Msg, error) {
	if smm != nil {
		smm.ID = m.id
		smm.Status = m.status
		smm.RCode = xdnsRcode(m.ans)
	}
	return m.ans, m.err
}

func xdnsRcode(m *dns.Msg) int {
	if m == nil {
		return 0
	}
	return m.Rcode
}

type mockFwdGateway struct {
	Gateway
	nonalg *dns.Msg
	ans1   *dns.Msg
	err    error
}

func (g *mockFwdGateway) q(_, _ Transport, _ []netip.Addr, _, _, _, _ string, _ *dns.Msg, _ *x.DNSSummary) (*dns.Msg, *dns.Msg, error) {
	return g.nonalg, g.ans1, g.err
}

func TestForwardPreservesServFailMsg(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("servfail.example.", dns.TypeA)

	servfail := new(dns.Msg)
	servfail.SetReply(q)
	servfail.Rcode = dns.RcodeServerFailure

	upstreamErr := errors.New("upstream servfail")

	t.Run("real_gateway_returns_nonalg_servfail", func(t *testing.T) {
		tr := &mockFwdTransport{id: "t1", ans: servfail, err: upstreamErr, status: TransportError}
		r := &resolver{
			ctx:        context.Background(),
			transports: map[string]Transport{"t1": tr},
			listener:   &mockFwdListener{},
			smms:       make(chan *x.DNSSummary, 4),
		}
		r.gateway = NewDNSGateway(r.ctx, nil, r, nil)

		res, tid, err := r.forward(q, OriginTunnel, "fid1", "1000", "t1")
		if err == nil {
			t.Fatal("expected non-nil err on SERVFAIL")
		}
		if tid != "t1" {
			t.Fatalf("tid = %q, want %q", tid, "t1")
		}
		if res == nil {
			t.Fatal("expected non-nil SERVFAIL dns.Msg, got nil")
		}
		if res.Rcode != dns.RcodeServerFailure {
			t.Fatalf("res.Rcode = %d, want %d (SERVFAIL)", res.Rcode, dns.RcodeServerFailure)
		}
	})

	t.Run("gateway_returns_ans1_servfail", func(t *testing.T) {
		tr := &mockFwdTransport{id: "t1", ans: servfail, err: upstreamErr, status: TransportError}
		r := &resolver{
			ctx:        context.Background(),
			transports: map[string]Transport{"t1": tr},
			listener:   &mockFwdListener{},
			smms:       make(chan *x.DNSSummary, 4),
			gateway:    &mockFwdGateway{nonalg: nil, ans1: servfail, err: upstreamErr},
		}

		res, tid, err := r.forward(q, OriginTunnel, "fid2", "1000", "t1")
		if err == nil {
			t.Fatal("expected non-nil err on SERVFAIL")
		}
		if tid != "t1" {
			t.Fatalf("tid = %q, want %q", tid, "t1")
		}
		if res != servfail {
			t.Fatalf("res = %v, want preserved ans1 SERVFAIL msg", res)
		}
	})

	t.Run("alg_error_does_not_leak_nonalg", func(t *testing.T) {
		okAns := new(dns.Msg)
		okAns.SetReply(q)
		tr := &mockFwdTransport{id: "t1", ans: okAns, err: nil, status: Complete}
		r := &resolver{
			ctx:        context.Background(),
			transports: map[string]Transport{"t1": tr},
			listener:   &mockFwdListener{},
			smms:       make(chan *x.DNSSummary, 4),
			gateway:    &mockFwdGateway{nonalg: okAns, ans1: nil, err: errAlgNotAvail},
		}

		res, _, err := r.forward(q, OriginTunnel, "fid3", "1000", "t1")
		if !errors.Is(err, errAlgNotAvail) {
			t.Fatalf("err = %v, want %v", err, errAlgNotAvail)
		}
		if res != nil {
			t.Fatalf("expected nil res on alg error, got %v", res)
		}
	})
}
