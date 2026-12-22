// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestExit64Local4to6(t *testing.T) {
	tests := []struct {
		name      string
		network   string
		local     string
		wantNet   string
		wantLocal string
	}{
		{
			name:      "udp4_ipv4_any",
			network:   "udp4",
			local:     "0.0.0.0:0",
			wantNet:   "udp6",
			wantLocal: "[::]:0",
		},
		{
			name:      "tcp4_ipv4_loopback",
			network:   "tcp4",
			local:     "127.0.0.1:8080",
			wantNet:   "tcp6",
			wantLocal: "[::]:8080",
		},
		{
			name:      "udp_dualstack_ipv4",
			network:   "udp",
			local:     "10.0.0.1:5353",
			wantNet:   "udp",
			wantLocal: "[::]:5353",
		},
		{
			name:      "tcp_dualstack_ipv4",
			network:   "tcp",
			local:     "192.168.1.10:443",
			wantNet:   "tcp",
			wantLocal: "[::]:443",
		},
		{
			name:      "udp4_ipv6_local_upgraded",
			network:   "udp4",
			local:     "[::]:53",
			wantNet:   "udp6",
			wantLocal: "[::]:53",
		},
		{
			name:      "tcp6_ipv6_local_preserved",
			network:   "tcp6",
			local:     "[::1]:9000",
			wantNet:   "tcp6",
			wantLocal: "[::1]:9000",
		},
		{
			name:      "udp4_v4mapped_v6_untouched",
			network:   "udp4",
			local:     "[::ffff:127.0.0.1]:53",
			wantNet:   "udp4",
			wantLocal: "[::ffff:127.0.0.1]:53",
		},
		{
			name:      "invalid_local",
			network:   "udp4",
			local:     "not-an-addr",
			wantNet:   "udp4",
			wantLocal: "",
		},
		{
			name:      "empty_local",
			network:   "tcp4",
			local:     "",
			wantNet:   "tcp4",
			wantLocal: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotNet, gotLocal := local4to6(tc.network, tc.local)
			if gotNet != tc.wantNet || gotLocal != tc.wantLocal {
				t.Fatalf("local4to6(%q, %q) = (%q, %q), want (%q, %q)",
					tc.network, tc.local, gotNet, gotLocal, tc.wantNet, tc.wantLocal)
			}
		})
	}
}

func TestExit64AnnounceAndAccept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	h := NewExit64Proxy(ctx, nil)
	t.Cleanup(func() { _ = h.Stop() })

	t.Run("announce_udp4_rewrites_to_udp6", func(t *testing.T) {
		pc, err := h.Announce("udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("Announce(udp4, 0.0.0.0:0) failed: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })

		ipp, err := netip.ParseAddrPort(pc.LocalAddr().String())
		if err != nil || !ipp.IsValid() || !ipp.Addr().Is6() {
			t.Fatalf("expected valid IPv6 bound addr, got %v (err=%v)", pc.LocalAddr(), err)
		}
	})

	t.Run("accept_tcp4_rewrites_to_tcp6", func(t *testing.T) {
		ln, err := h.Accept("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Accept(tcp4, 127.0.0.1:0) failed: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		ipp, err := netip.ParseAddrPort(ln.Addr().String())
		if err != nil || !ipp.IsValid() || !ipp.Addr().Is6() {
			t.Fatalf("expected valid IPv6 listener addr, got %v (err=%v)", ln.Addr(), err)
		}
	})

	t.Run("invalid_local_returns_errNoAuto464XLAT", func(t *testing.T) {
		if _, err := h.Announce("udp4", "invalid"); !errors.Is(err, errNoAuto464XLAT) {
			t.Fatalf("Announce(udp4, invalid) err = %v, want %v", err, errNoAuto464XLAT)
		}
		if _, err := h.Accept("tcp4", ""); !errors.Is(err, errNoAuto464XLAT) {
			t.Fatalf("Accept(tcp4, empty) err = %v, want %v", err, errNoAuto464XLAT)
		}
	})
}

func TestExit64Probe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	h := NewExit64Proxy(ctx, nil)
	t.Cleanup(func() { _ = h.Stop() })

	t.Run("probe_udp4_rewrites_to_udp6", func(t *testing.T) {
		pc, err := h.Probe("udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("Probe(udp4, 0.0.0.0:0) failed: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })

		ipp, err := netip.ParseAddrPort(pc.LocalAddr().String())
		if err != nil || !ipp.IsValid() || !ipp.Addr().Is6() {
			t.Fatalf("expected valid IPv6 bound addr, got %v (err=%v)", pc.LocalAddr(), err)
		}
	})

	t.Run("probe_udp_rewrites_to_ipv6", func(t *testing.T) {
		pc, err := h.Probe("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Probe(udp, 127.0.0.1:0) failed: %v", err)
		}
		t.Cleanup(func() { _ = pc.Close() })

		ipp, err := netip.ParseAddrPort(pc.LocalAddr().String())
		if err != nil || !ipp.IsValid() || !ipp.Addr().Is6() {
			t.Fatalf("expected valid IPv6 bound addr, got %v (err=%v)", pc.LocalAddr(), err)
		}
	})

	t.Run("invalid_local_returns_errNoAuto464XLAT", func(t *testing.T) {
		if _, err := h.Probe("udp4", "invalid"); !errors.Is(err, errNoAuto464XLAT) {
			t.Fatalf("Probe(udp4, invalid) err = %v, want %v", err, errNoAuto464XLAT)
		}
		if _, err := h.Probe("udp4", ""); !errors.Is(err, errNoAuto464XLAT) {
			t.Fatalf("Probe(udp4, empty) err = %v, want %v", err, errNoAuto464XLAT)
		}
	})
}
