// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package xdns

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestAQuadALoopback(t *testing.T) {
	hdr := func(rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: "example.com.", Rrtype: rrtype, Class: dns.ClassINET, Ttl: 60}
	}

	cases := []struct {
		name string
		msg  *dns.Msg
		want bool
	}{
		{name: "nil", msg: nil, want: false},
		{name: "empty", msg: new(dns.Msg), want: false},
		{
			name: "ipv4_127_0_0_1",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(127, 0, 0, 1)}}},
			want: true,
		},
		{
			name: "ipv4_127_0_1_1",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(127, 0, 1, 1)}}},
			want: true,
		},
		{
			name: "ipv4_unspecified",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4zero}}},
			want: false,
		},
		{
			name: "ipv4_public",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(1, 1, 1, 1)}}},
			want: false,
		},
		{
			name: "ipv6_loopback",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.IPv6loopback}}},
			want: true,
		},
		{
			name: "ipv6_unspecified",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.IPv6zero}}},
			want: false,
		},
		{
			name: "ipv6_public",
			msg:  &dns.Msg{Answer: []dns.RR{&dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.ParseIP("2606:4700:4700::1111")}}},
			want: false,
		},
		{
			name: "cname_plus_loopback",
			msg: &dns.Msg{Answer: []dns.RR{
				&dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: "sinkhole.example."},
				&dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(127, 0, 0, 1)},
			}},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AQuadALoopback(tc.msg); got != tc.want {
				t.Fatalf("AQuadALoopback(%s) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}
}
