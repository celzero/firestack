// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x64

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/settings"
	"github.com/miekg/dns"
)

type mockMapper struct {
	lookupFn func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error)
}

func (m *mockMapper) Lookup(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
	return m.lookupFn(q, uid, tids...)
}

func (m *mockMapper) LookupNetIP(_ context.Context, _, _, _ string, _ ...string) ([]netip.Addr, error) {
	return nil, nil
}

func newTestDns64() *dns64 {
	return &dns64{
		ctx:      context.Background(),
		ip64:     make(map[string][]net.IPNet),
		uniqIP64: make(map[string]map[string]struct{}),
	}
}

func TestEvalRestoresQuestionAndID(t *testing.T) {
	d := newTestDns64()
	_, wkp, err := net.ParseCIDR("64:ff9b::/96")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}
	d.register("r1")
	if err := d.addNat64Prefix("r1", *wkp); err != nil {
		t.Fatalf("addNat64Prefix: %v", err)
	}

	d.kickstart(&mockMapper{
		lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
			if len(q.Question) == 0 || q.Question[0].Qtype != dns.TypeA {
				t.Fatalf("expected TypeA internal query, got %+v", q.Question)
			}
			resp := new(dns.Msg)
			resp.SetReply(q)
			resp.Id = 0x9999 // intentionally differ from ansin.Id to verify restoration
			resp.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Question[0].Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					A: net.IPv4(192, 0, 2, 1).To4(),
				},
			}
			return resp, nil
		},
	})

	ansin := new(dns.Msg)
	ansin.SetQuestion("example.com.", dns.TypeAAAA)
	ansin.Response = true
	ansin.Id = 0x1234

	ans64 := d.eval(dnsx.NetTypeUDP, false, ansin, "r1", "0")
	if ans64 == nil {
		t.Fatalf("eval returned nil")
	}
	if ans64.Id != 0x1234 {
		t.Fatalf("ans64.Id = %#x, want %#x", ans64.Id, 0x1234)
	}
	if len(ans64.Question) != 1 || ans64.Question[0].Qtype != dns.TypeAAAA || ans64.Question[0].Name != "example.com." {
		t.Fatalf("ans64.Question = %+v, want AAAA example.com.", ans64.Question)
	}
	if len(ans64.Answer) != 1 {
		t.Fatalf("len(ans64.Answer) = %d, want 1", len(ans64.Answer))
	}
	aaaa, ok := ans64.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("ans64.Answer[0] is %T, want *dns.AAAA", ans64.Answer[0])
	}
	wantIP := net.ParseIP("64:ff9b::192.0.2.1")
	if !aaaa.AAAA.Equal(wantIP) {
		t.Fatalf("synthesized AAAA = %s, want %s", aaaa.AAAA, wantIP)
	}
}

func TestPauseOrResumeAndAddResolver(t *testing.T) {
	prevPt := settings.PtMode.Load()
	prevUse4, prevUse6 := dialers.Use4(), dialers.Use6()
	defer func() {
		settings.PtMode.Store(prevPt)
		switch {
		case prevUse4 && prevUse6:
			dialers.IPProtos(settings.IP46)
		case prevUse6:
			dialers.IPProtos(settings.IP6)
		default:
			dialers.IPProtos(settings.IP4)
		}
	}()

	d := newTestDns64()
	d.kickstart(&mockMapper{
		lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
			resp := new(dns.Msg)
			resp.SetReply(q)
			resp.Answer = []dns.RR{
				&dns.AAAA{
					Hdr: dns.RR_Header{
						Name:   dnsx.Rfc7050WKN,
						Rrtype: dns.TypeAAAA,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					AAAA: net.ParseIP("64:ff9b::192.0.0.170"),
				},
			}
			return resp, nil
		},
	})

	// PtModeAuto with IP46 (has6 && has4) -> pauses
	settings.PtMode.Store(settings.PtModeAuto)
	dialers.IPProtos(settings.IP46)
	d.pauseOrResume()
	if !d.isPaused() {
		t.Fatalf("PtModeAuto + IP46: expected paused=true")
	}

	// PtModeAuto with IP6 (has6 && !has4) -> resumes
	dialers.IPProtos(settings.IP6)
	d.pauseOrResume()
	if d.isPaused() {
		t.Fatalf("PtModeAuto + IP6: expected paused=false")
	}

	// AddResolver when active -> returns true and populates prefix
	if ok := d.AddResolver("r-test"); !ok {
		t.Fatalf("AddResolver(r-test) when unpaused = false, want true")
	}
	if got := d.get("r-test"); len(got) == 0 {
		t.Fatalf("expected non-empty prefixes for r-test")
	}

	// PtModeAuto with IP4 (!has6) -> pauses
	dialers.IPProtos(settings.IP4)
	d.pauseOrResume()
	if !d.isPaused() {
		t.Fatalf("PtModeAuto + IP4: expected paused=true")
	}

	// AddResolver when paused -> returns false
	if ok := d.AddResolver("r-paused"); ok {
		t.Fatalf("AddResolver(r-paused) when paused = true, want false")
	}

	// PtModeForce46 -> resumes and re-adds dormant resolver
	settings.PtMode.Store(settings.PtModeForce46)
	d.pauseOrResume()
	if d.isPaused() {
		t.Fatalf("PtModeForce46: expected paused=false")
	}
	if got := d.get("r-test"); len(got) == 0 {
		t.Fatalf("expected r-test to be re-added on resume")
	}

	// PtModeNone -> pauses
	settings.PtMode.Store(settings.PtModeNone)
	d.pauseOrResume()
	if !d.isPaused() {
		t.Fatalf("PtModeNone: expected paused=true")
	}

	// PtModeForce64 -> resumes
	settings.PtMode.Store(settings.PtModeForce64)
	d.pauseOrResume()
	if d.isPaused() {
		t.Fatalf("PtModeForce64: expected paused=false")
	}
}

func TestAddResolverUnderlayUsesSystemTransportOnResume(t *testing.T) {
	prevPt := settings.PtMode.Load()
	prevUse4, prevUse6 := dialers.Use4(), dialers.Use6()
	t.Cleanup(func() {
		settings.PtMode.Store(prevPt)
		switch {
		case prevUse4 && prevUse6:
			dialers.IPProtos(settings.IP46)
		case prevUse6:
			dialers.IPProtos(settings.IP6)
		default:
			dialers.IPProtos(settings.IP4)
		}
	})

	_, wantNet, err := net.ParseCIDR("64:ff9b::/96")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	makeAAAA := func(q *dns.Msg, truncated bool) *dns.Msg {
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.Truncated = truncated
		resp.Answer = []dns.RR{
			&dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   dnsx.Rfc7050WKN,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				AAAA: net.ParseIP("64:ff9b::192.0.0.170"),
			},
		}
		return resp
	}

	hasPrefix := func(nets []net.IPNet, target *net.IPNet) bool {
		for _, n := range nets {
			if n.String() == target.String() {
				return true
			}
		}
		return false
	}

	t.Run("resume_underlay_uses_system_transport", func(t *testing.T) {
		settings.PtMode.Store(settings.PtModeNone)
		d := newTestDns64()
		d.pauseOrResume()
		if !d.isPaused() {
			t.Fatalf("expected paused=true under PtModeNone")
		}

		var recorded [][]string
		d.kickstart(&mockMapper{
			lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
				cp := append([]string(nil), tids...)
				recorded = append(recorded, cp)
				if len(tids) == 1 && tids[0] == dnsx.System {
					return makeAAAA(q, false), nil
				}
				return nil, errors.New("errNoSuchTransport")
			},
		})

		if ok := d.AddResolver(dnsx.System); ok {
			t.Fatalf("AddResolver(dnsx.System) while paused = true, want false")
		}
		all := d.allIP64s()
		if _, exists := all[dnsx.UnderlayResolver]; !exists {
			t.Fatalf("expected d.allIP64s() to contain %q while paused, got %v", dnsx.UnderlayResolver, all)
		}

		settings.PtMode.Store(settings.PtModeForce64)
		d.pauseOrResume()
		if d.isPaused() {
			t.Fatalf("expected paused=false under PtModeForce64")
		}

		if len(recorded) == 0 {
			t.Fatalf("expected mockMapper to be called on resume, got 0 calls")
		}
		for i, tids := range recorded {
			if len(tids) != 1 || tids[0] != dnsx.System {
				t.Fatalf("call %d tids = %v, want [%s]", i, tids, dnsx.System)
			}
		}

		all = d.allIP64s()
		nets, exists := all[dnsx.UnderlayResolver]
		if !exists {
			t.Fatalf("expected %q to remain in d.allIP64s() after resume", dnsx.UnderlayResolver)
		}
		if !hasPrefix(nets, wantNet) {
			t.Fatalf("expected %q prefixes to contain %s, got %v", dnsx.UnderlayResolver, wantNet, nets)
		}
	})

	t.Run("direct_underlay_and_truncated_tcp_retry_use_system", func(t *testing.T) {
		settings.PtMode.Store(settings.PtModeForce64)
		d := newTestDns64()
		d.pauseOrResume()
		if d.isPaused() {
			t.Fatalf("expected paused=false under PtModeForce64")
		}

		var recorded [][]string
		calls := 0
		d.kickstart(&mockMapper{
			lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
				calls++
				cp := append([]string(nil), tids...)
				recorded = append(recorded, cp)
				if calls == 1 {
					return makeAAAA(q, true), nil
				}
				return makeAAAA(q, false), nil
			},
		})

		if ok := d.AddResolver(dnsx.UnderlayResolver); !ok {
			t.Fatalf("AddResolver(dnsx.UnderlayResolver) = false, want true")
		}
		if calls != 2 {
			t.Fatalf("mockMapper call count = %d, want 2", calls)
		}
		for i, tids := range recorded {
			if len(tids) != 1 || tids[0] != dnsx.System {
				t.Fatalf("call %d tids = %v, want [%s]", i, tids, dnsx.System)
			}
		}

		all := d.allIP64s()
		nets, exists := all[dnsx.UnderlayResolver]
		if !exists {
			t.Fatalf("expected %q in d.allIP64s()", dnsx.UnderlayResolver)
		}
		if !hasPrefix(nets, wantNet) {
			t.Fatalf("expected %q prefixes to contain %s, got %v", dnsx.UnderlayResolver, wantNet, nets)
		}
	})
}

func TestEvalSkipsRfc7050Discovery(t *testing.T) {
	d := newTestDns64()
	if err := d.ofLocal464(); err != nil {
		t.Fatalf("ofLocal464: %v", err)
	}
	d.kickstart(&mockMapper{
		lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
			t.Fatalf("unexpected lookup for %+v", q.Question)
			return nil, nil
		},
	})

	ipv4onlyArpaAAAAMsg := new(dns.Msg)
	ipv4onlyArpaAAAAMsg.SetQuestion(dnsx.Rfc7050WKN, dns.TypeAAAA)
	ipv4onlyArpaAAAAMsg.Response = true
	ipv4onlyArpaAAAAMsg.Id = 0x5678

	if got := d.eval("udp", true, ipv4onlyArpaAAAAMsg, dnsx.System, "0"); got != nil {
		t.Fatalf("eval(ipv4only.arpa, force64=true) = %v, want nil", got)
	}
}

func TestAddNat64PrefixRejectsLocal464ForOtherResolvers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	d := newDns64(ctx)
	if got := d.get(dnsx.Local464Resolver); len(got) == 0 {
		t.Fatalf("expected Local464Resolver to be populated synchronously by newDns64")
	}

	d.register(dnsx.UnderlayResolver)
	if err := d.add(dnsx.UnderlayResolver, []net.IP{net.ParseIP("64:ff9b:1:fffe::192.0.0.170")}); !errors.Is(err, errEmpty) {
		t.Fatalf("add(local464 to UnderlayResolver) err = %v, want %v", err, errEmpty)
	}
	if got := d.get(dnsx.UnderlayResolver); len(got) != 0 {
		t.Fatalf("expected UnderlayResolver prefixes to remain empty, got %v", got)
	}

	if err := d.add(dnsx.UnderlayResolver, []net.IP{net.ParseIP("64:ff9b::192.0.0.170")}); err != nil {
		t.Fatalf("add(real carrier prefix to UnderlayResolver) err = %v, want nil", err)
	}
	got := d.get(dnsx.UnderlayResolver)
	if len(got) != 1 || got[0].String() != "64:ff9b::/96" {
		t.Fatalf("UnderlayResolver prefixes = %v, want [64:ff9b::/96]", got)
	}
}

func TestPauseOrResumeKeepsLocal464Intact(t *testing.T) {
	prevPt := settings.PtMode.Load()
	prevUse4, prevUse6 := dialers.Use4(), dialers.Use6()
	t.Cleanup(func() {
		settings.PtMode.Store(prevPt)
		switch {
		case prevUse4 && prevUse6:
			dialers.IPProtos(settings.IP46)
		case prevUse6:
			dialers.IPProtos(settings.IP6)
		default:
			dialers.IPProtos(settings.IP4)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	d := newDns64(ctx)
	before := d.get(dnsx.Local464Resolver)
	if len(before) != 1 || before[0].String() != local464PrefixStr {
		t.Fatalf("initial Local464Resolver = %v, want [%s]", before, local464PrefixStr)
	}

	settings.PtMode.Store(settings.PtModeNone)
	d.pauseOrResume()
	if !d.isPaused() {
		t.Fatalf("expected paused=true under PtModeNone")
	}

	settings.PtMode.Store(settings.PtModeForce64)
	d.pauseOrResume()
	if d.isPaused() {
		t.Fatalf("expected paused=false under PtModeForce64")
	}

	after := d.get(dnsx.Local464Resolver)
	if len(after) != 1 || after[0].String() != local464PrefixStr {
		t.Fatalf("Local464Resolver after pause/resume = %v, want [%s]", after, local464PrefixStr)
	}
}

func TestEvalSkipsLoopbackSinkhole(t *testing.T) {
	_, wkp, err := net.ParseCIDR("64:ff9b::/96")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}

	t.Run("ansin_aaaa_loopback_skips_dns64", func(t *testing.T) {
		d := newTestDns64()
		d.register("r1")
		if err := d.addNat64Prefix("r1", *wkp); err != nil {
			t.Fatalf("addNat64Prefix: %v", err)
		}
		d.kickstart(&mockMapper{
			lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
				t.Fatalf("unexpected lookup64 for loopback AAAA answer: %+v", q.Question)
				return nil, nil
			},
		})

		ansin := new(dns.Msg)
		ansin.SetQuestion("blocked.example.", dns.TypeAAAA)
		ansin.Response = true
		ansin.Answer = []dns.RR{
			&dns.AAAA{
				Hdr:  dns.RR_Header{Name: "blocked.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.IPv6loopback,
			},
		}

		if got := d.eval(dnsx.NetTypeUDP, true, ansin, "r1", "0"); got != nil {
			t.Fatalf("eval(loopback AAAA, force64=true) = %v, want nil", got)
		}
	})

	t.Run("query64_a_loopback_skips_dns64", func(t *testing.T) {
		d := newTestDns64()
		d.register("r1")
		if err := d.addNat64Prefix("r1", *wkp); err != nil {
			t.Fatalf("addNat64Prefix: %v", err)
		}
		d.kickstart(&mockMapper{
			lookupFn: func(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
				resp := new(dns.Msg)
				resp.SetReply(q)
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.IPv4(127, 0, 0, 1).To4(),
					},
				}
				return resp, nil
			},
		})

		ansin := new(dns.Msg)
		ansin.SetQuestion("blocked.example.", dns.TypeAAAA)
		ansin.Response = true

		if got := d.eval(dnsx.NetTypeUDP, false, ansin, "r1", "0"); got != nil {
			t.Fatalf("eval(query64 loopback A) = %v, want nil", got)
		}
	})
}
