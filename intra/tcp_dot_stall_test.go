// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"net/netip"
	"testing"
)

func TestShouldStallBlockedTCP(t *testing.T) {
	cases := []struct {
		name   string
		target netip.AddrPort
		want   bool
	}{
		{
			name:   "dot_v4_port_853_never_stalls",
			target: netip.MustParseAddrPort("1.1.1.1:853"),
			want:   false,
		},
		{
			name:   "dot_v6_port_853_never_stalls",
			target: netip.MustParseAddrPort("[2606:4700:4700::1111]:853"),
			want:   false,
		},
		{
			name:   "tunnel_dns_port_53_stalls",
			target: netip.MustParseAddrPort("10.111.222.3:53"),
			want:   true,
		},
		{
			name:   "non_tunnel_port_53_stalls",
			target: netip.MustParseAddrPort("8.8.8.8:53"),
			want:   true,
		},
		{
			name:   "regular_https_stalls",
			target: netip.MustParseAddrPort("1.1.1.1:443"),
			want:   true,
		},
		{
			name:   "invalid_target_stalls",
			target: netip.AddrPort{},
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldStallBlockedTCP(tc.target); got != tc.want {
				t.Errorf("shouldStallBlockedTCP(%s) = %t, want %t",
					tc.target, got, tc.want)
			}
		})
	}
}
