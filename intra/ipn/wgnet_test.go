// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/ipn/wg"
)

func TestUnmapLocal464(t *testing.T) {
	tests := []struct {
		name      string
		in        netip.Addr
		wantAddr  netip.Addr
		wantValid bool
		wantLocal bool
	}{
		{
			name:      "valid local464",
			in:        netip.MustParseAddr("64:ff9b:1:fffe::1.2.3.4"),
			wantAddr:  netip.MustParseAddr("1.2.3.4"),
			wantValid: true,
			wantLocal: true,
		},
		{
			name:      "unspecified local464",
			in:        netip.MustParseAddr("64:ff9b:1:fffe::"),
			wantAddr:  netip.Addr{},
			wantValid: false,
			wantLocal: true,
		},
		{
			name:      "valid rfc6052 nat64",
			in:        netip.MustParseAddr("64:ff9b::8.8.8.8"),
			wantAddr:  netip.MustParseAddr("8.8.8.8"),
			wantValid: true,
			wantLocal: true,
		},
		{
			name:      "unspecified rfc6052 nat64",
			in:        netip.MustParseAddr("64:ff9b::"),
			wantAddr:  netip.Addr{},
			wantValid: false,
			wantLocal: true,
		},
		{
			name:      "regular ipv6 untouched",
			in:        netip.MustParseAddr("2001:db8::1"),
			wantAddr:  netip.MustParseAddr("2001:db8::1"),
			wantValid: true,
			wantLocal: false,
		},
		{
			name:      "regular ipv4 untouched",
			in:        netip.MustParseAddr("1.2.3.4"),
			wantAddr:  netip.MustParseAddr("1.2.3.4"),
			wantValid: true,
			wantLocal: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, wasLocal := unmapLocal464(tc.in)
			if wasLocal != tc.wantLocal {
				t.Fatalf("unmapLocal464(%s) wasLocal = %v, want %v", tc.in, wasLocal, tc.wantLocal)
			}
			if got.IsValid() != tc.wantValid {
				t.Fatalf("unmapLocal464(%s) valid = %v, want %v (got %v)", tc.in, got.IsValid(), tc.wantValid, got)
			}
			if tc.wantValid && got != tc.wantAddr {
				t.Fatalf("unmapLocal464(%s) = %s, want %s", tc.in, got, tc.wantAddr)
			}
		})
	}
}

func newTestWgtun(v4, v6 bool) *wgtun {
	h := &wgtun{id: "testwg"}
	h.hasV4.Store(v4)
	h.hasV6.Store(v6)
	return h
}

func TestWgtunDialFamilyAndLocal464Filter(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name   string
		v4, v6 bool
		remote string
	}{
		{
			name:   "v4-only rejects real ipv6",
			v4:     true,
			v6:     false,
			remote: "[2001:db8::1]:443",
		},
		{
			name:   "v6-only rejects ipv4",
			v4:     false,
			v6:     true,
			remote: "1.2.3.4:443",
		},
		{
			name:   "v6-only rejects de-NATted local464",
			v4:     false,
			v6:     true,
			remote: "[64:ff9b:1:fffe::102:304]:443",
		},
		{
			name:   "dual-stack rejects unspecified local464",
			v4:     true,
			v6:     true,
			remote: "[64:ff9b:1:fffe::]:443",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestWgtun(tc.v4, tc.v6)
			conn, err := h.dial(ctx, "tcp", "", tc.remote)
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("expected nil conn for %s, got %v", tc.remote, conn)
			}
			if !errors.Is(err, errNoSuitableAddress) {
				t.Fatalf("dial(%s) err = %v, want errNoSuitableAddress", tc.remote, err)
			}
		})
	}
}

func TestFilterDialAddrsRFC6052AndLocal464(t *testing.T) {
	nat64 := netip.MustParseAddr("64:ff9b::808:808")
	local464 := netip.MustParseAddr("64:ff9b:1:fffe::102:304")
	v4Fallback := netip.MustParseAddr("8.8.8.8")
	local464V4 := netip.MustParseAddr("1.2.3.4")

	tests := []struct {
		name     string
		in       netip.Addr
		acceptV4 bool
		acceptV6 bool
		want     []netip.AddrPort
	}{
		{
			name:     "v6-only or tcp6 keeps rfc6052 as ipv6",
			in:       nat64,
			acceptV4: false,
			acceptV6: true,
			want:     []netip.AddrPort{netip.AddrPortFrom(nat64, 443)},
		},
		{
			name:     "dual-stack keeps rfc6052 ipv6 with ipv4 fallback",
			in:       nat64,
			acceptV4: true,
			acceptV6: true,
			want: []netip.AddrPort{
				netip.AddrPortFrom(nat64, 443),
				netip.AddrPortFrom(v4Fallback, 443),
			},
		},
		{
			name:     "v4-only uses rfc6052 embedded ipv4",
			in:       nat64,
			acceptV4: true,
			acceptV6: false,
			want:     []netip.AddrPort{netip.AddrPortFrom(v4Fallback, 443)},
		},
		{
			name:     "v6-only rejects local464",
			in:       local464,
			acceptV4: false,
			acceptV6: true,
			want:     nil,
		},
		{
			name:     "v4-only de-NATs local464",
			in:       local464,
			acceptV4: true,
			acceptV6: false,
			want:     []netip.AddrPort{netip.AddrPortFrom(local464V4, 443)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := filterDialAddrs([]netip.Addr{tc.in}, 443, tc.acceptV4, tc.acceptV6)
			if len(got) != len(tc.want) {
				t.Fatalf("filterDialAddrs(%s, v4=%v, v6=%v) = %v, want %v", tc.in, tc.acceptV4, tc.acceptV6, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("filterDialAddrs[%d] = %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestWgtunListenerIgnoresFamilyMismatch(t *testing.T) {
	h := newTestWgtun(true, false)
	h.status.Store(TOK)
	h.latestOpen.Store(now())
	const initialReason = "TOK: healthy"
	h.statusReason.Store(initialReason)

	h.listener(wg.Con, &net.OpError{Op: "dial", Err: errNoSuitableAddress})

	if got := h.status.Load(); got != TOK {
		t.Fatalf("status after family mismatch = %s, want %s", pxstatus(got), pxstatus(TOK))
	}
	if gotReason := h.statusReason.Load(); gotReason != initialReason {
		t.Fatalf("statusReason = %q, want %q", gotReason, initialReason)
	}

	h.listener(wg.Con, errors.New("dial timeout"))

	if got := h.status.Load(); got != TKO {
		t.Fatalf("status after real dial error = %s, want %s", pxstatus(got), pxstatus(TKO))
	}
}
