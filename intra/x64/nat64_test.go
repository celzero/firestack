// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package x64

import (
	"net"
	"testing"
)

func TestIP4to6AndIP6to4RoundTrip(t *testing.T) {
	ip4 := net.IPv4(192, 0, 2, 33).To4()

	cases := []struct {
		name     string
		cidr     string
		wantIP6  string
		checkU0  bool
	}{
		{
			name:    "prefix32",
			cidr:    "2001:db8::/32",
			wantIP6: "2001:db8:c000:221::",
			checkU0: true,
		},
		{
			name:    "prefix40",
			cidr:    "2001:db8:100::/40",
			wantIP6: "2001:db8:1c0:2:21::",
			checkU0: true,
		},
		{
			name:    "prefix48",
			cidr:    "2001:db8:122::/48",
			wantIP6: "2001:db8:122:c000:2:2100::",
			checkU0: true,
		},
		{
			name:    "prefix56",
			cidr:    "2001:db8:122:300::/56",
			wantIP6: "2001:db8:122:3c0:0:221::",
			checkU0: true,
		},
		{
			name:    "prefix64",
			cidr:    "2001:db8:122:344::/64",
			wantIP6: "2001:db8:122:344:c0:2:2100::",
			checkU0: true,
		},
		{
			name:    "prefix96",
			cidr:    "64:ff9b::/96",
			wantIP6: "64:ff9b::192.0.2.33",
			checkU0: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, p64, err := net.ParseCIDR(tc.cidr)
			if err != nil {
				t.Fatalf("ParseCIDR(%q): %v", tc.cidr, err)
			}

			got6 := ip4to6(p64, ip4)
			if got6 == nil {
				t.Fatalf("ip4to6(%s, %s) = nil", tc.cidr, ip4)
			}
			want6 := net.ParseIP(tc.wantIP6)
			if !got6.Equal(want6) {
				t.Fatalf("ip4to6(%s, %s) = %s, want %s", tc.cidr, ip4, got6, want6)
			}
			if tc.checkU0 && got6[8] != 0 {
				t.Fatalf("ip4to6(%s, %s) byte 8 (u-bit) = %#x, want 0", tc.cidr, ip4, got6[8])
			}

			got4 := ip6to4(p64, got6)
			if !got4.Equal(ip4) {
				t.Fatalf("ip6to4(%s, %s) = %s, want %s", tc.cidr, got6, got4, ip4)
			}
		})
	}
}

func TestIP4to6ClearsUBitWhenPrefixHasDirtyByte8(t *testing.T) {
	p64 := &net.IPNet{
		IP:   net.ParseIP("2001:db8::ff00:0:0:0"),
		Mask: net.CIDRMask(32, 128),
	}
	ip4 := net.IPv4(198, 51, 100, 7).To4()

	got6 := ip4to6(p64, ip4)
	if got6 == nil {
		t.Fatalf("ip4to6 returned nil")
	}
	if got6[8] != 0 {
		t.Fatalf("expected byte 8 to be 0, got %#x", got6[8])
	}
	if got4 := ip6to4(p64, got6); !got4.Equal(ip4) {
		t.Fatalf("round-trip got %s, want %s", got4, ip4)
	}
}

func TestNat64InvalidInputs(t *testing.T) {
	_, wkp, _ := net.ParseCIDR("64:ff9b::/96")
	_, tooLong, _ := net.ParseCIDR("64:ff9b::/104")
	_, bad64, _ := net.ParseCIDR("2001:db8::/128")

	if got := ip4to6(nil, net.IPv4(1, 2, 3, 4)); got != nil {
		t.Fatalf("ip4to6(nil prefix) = %v, want nil", got)
	}
	if got := ip6to4(nil, net.ParseIP("64:ff9b::1.2.3.4")); got != nil {
		t.Fatalf("ip6to4(nil prefix) = %v, want nil", got)
	}
	if got := ip4to6(wkp, nil); got != nil {
		t.Fatalf("ip4to6(nil ip4) = %v, want nil", got)
	}
	if got := ip4to6(wkp, net.ParseIP("2001:db8::1")); got != nil {
		t.Fatalf("ip4to6(non-v4 ip6) = %v, want nil", got)
	}
	if got := ip4to6(tooLong, net.IPv4(1, 2, 3, 4)); got != nil {
		t.Fatalf("ip4to6(/104) = %v, want nil", got)
	}
	if got := ip4to6(bad64, net.IPv4(1, 2, 3, 4)); got != nil {
		t.Fatalf("ip4to6(/128) = %v, want nil", got)
	}
	if got := ip6to4(tooLong, net.ParseIP("64:ff9b::1.2.3.4")); got != nil {
		t.Fatalf("ip6to4(/104) = %v, want nil", got)
	}
	if got := ip6to4(wkp, nil); got != nil {
		t.Fatalf("ip6to4(nil ip6) = %v, want nil", got)
	}
	if got := ip6to4(wkp, net.IPv4(1, 2, 3, 4).To4()); got != nil {
		t.Fatalf("ip6to4(4-byte ip4) = %v, want nil", got)
	}
	if got := ip4to6(wkp, net.IPv4zero); !got.Equal(net.IPv6zero) {
		t.Fatalf("ip4to6(unspecified) = %v, want ::", got)
	}
	if got := ip6to4(wkp, net.IPv6zero); !got.Equal(net.IPv4zero) {
		t.Fatalf("ip6to4(unspecified) = %v, want 0.0.0.0", got)
	}
}
