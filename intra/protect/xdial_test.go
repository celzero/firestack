// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package protect

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestBindLocalAddr(t *testing.T) {
	tests := []struct {
		name    string
		network string
		local   string
		remote  string
		want    string
		wantOK  bool
	}{
		{
			name:    "tcp v4 local v4 remote",
			network: "tcp",
			local:   "10.111.222.1:1234",
			remote:  "1.2.3.4:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "tcp v6 local v4 remote prefers remote",
			network: "tcp",
			local:   "[fd00::1]:1234",
			remote:  "1.2.3.4:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "tcp v4 local v6 remote prefers remote",
			network: "tcp",
			local:   "10.111.222.1:1234",
			remote:  "[2001:db8::1]:443",
			want:    "[::]:1234",
			wantOK:  true,
		},
		{
			name:    "tcp v6 local v6 remote",
			network: "tcp",
			local:   "[fd00::1]:1234",
			remote:  "[2001:db8::1]:443",
			want:    "[::]:1234",
			wantOK:  true,
		},
		{
			name:    "tcp v4-mapped v6 remote unmaps to v4",
			network: "tcp",
			local:   "[::]:1234",
			remote:  "[::ffff:1.2.3.4]:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "tcp4 explicit overrides v6 local and hostname remote",
			network: "tcp4",
			local:   "[fd00::1]:1234",
			remote:  "example.com:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "udp4 explicit overrides v6 local",
			network: "udp4",
			local:   "[fd00::1]:5353",
			remote:  "example.com:53",
			want:    "0.0.0.0:5353",
			wantOK:  true,
		},
		{
			name:    "tcp6 explicit overrides v4 local",
			network: "tcp6",
			local:   "10.111.222.1:1234",
			remote:  "example.com:443",
			want:    "[::]:1234",
			wantOK:  true,
		},
		{
			name:    "udp6 explicit overrides v4 local",
			network: "udp6",
			local:   "10.111.222.1:5353",
			remote:  "example.com:53",
			want:    "[::]:5353",
			wantOK:  true,
		},
		{
			name:    "udp v4 remote",
			network: "udp",
			local:   "[::]:5353",
			remote:  "8.8.8.8:53",
			want:    "0.0.0.0:5353",
			wantOK:  true,
		},
		{
			name:    "udp v6 remote",
			network: "udp",
			local:   "0.0.0.0:5353",
			remote:  "[2001:4860:4860::8888]:53",
			want:    "[::]:5353",
			wantOK:  true,
		},
		{
			name:    "hostname remote falls back to v4 local",
			network: "tcp",
			local:   "10.111.222.1:1234",
			remote:  "example.com:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "hostname remote falls back to v6 local",
			network: "tcp",
			local:   "[fd00::1]:1234",
			remote:  "example.com:443",
			want:    "[::]:1234",
			wantOK:  true,
		},
		{
			name:    "bare port with v4 remote",
			network: "tcp",
			local:   ":1234",
			remote:  "1.2.3.4:443",
			want:    "0.0.0.0:1234",
			wantOK:  true,
		},
		{
			name:    "bare port with hostname remote skips bind addr",
			network: "tcp",
			local:   ":1234",
			remote:  "example.com:443",
			wantOK:  false,
		},
		{
			name:    "port zero is valid",
			network: "udp",
			local:   "0.0.0.0:0",
			remote:  "1.2.3.4:53",
			want:    "0.0.0.0:0",
			wantOK:  true,
		},
		{
			name:    "empty local",
			network: "tcp",
			local:   "",
			remote:  "1.2.3.4:443",
			wantOK:  false,
		},
		{
			name:    "non-numeric port",
			network: "tcp",
			local:   "0.0.0.0:https",
			remote:  "1.2.3.4:443",
			wantOK:  false,
		},
		{
			name:    "port overflow",
			network: "tcp",
			local:   "0.0.0.0:70000",
			remote:  "1.2.3.4:443",
			wantOK:  false,
		},
		{
			name:    "negative port",
			network: "tcp",
			local:   "0.0.0.0:-1",
			remote:  "1.2.3.4:443",
			wantOK:  false,
		},
		{
			name:    "unsupported network",
			network: "unix",
			local:   "0.0.0.0:1234",
			remote:  "1.2.3.4:443",
			wantOK:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := bindLocalAddr(tc.network, tc.local, tc.remote)
			if ok != tc.wantOK {
				t.Fatalf("bindLocalAddr(%q, %q, %q) ok = %v, want %v (got=%v)",
					tc.network, tc.local, tc.remote, ok, tc.wantOK, got)
			}
			if !tc.wantOK {
				return
			}
			want := netip.MustParseAddrPort(tc.want)
			if got != want {
				t.Fatalf("bindLocalAddr(%q, %q, %q) = %v, want %v",
					tc.network, tc.local, tc.remote, got, want)
			}
		})
	}
}

func TestRDialDialBindFamilyAndNetworkPreservation(t *testing.T) {
	tcp4Ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer tcp4Ln.Close()
	go func() {
		for {
			c, err := tcp4Ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	udp4Pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer udp4Pc.Close()

	var seenNet string
	d := &RDial{
		owner: "test",
		dialer: &net.Dialer{
			Control: func(network, address string, c syscall.RawConn) error {
				seenNet = network
				return nil
			},
		},
	}

	// Dual-stack "tcp" with v6 local and v4 remote must bind v4 (not [::]:0) and dial tcp4.
	seenNet = ""
	c, err := d.DialBind("tcp", "[::]:0", tcp4Ln.Addr().String())
	if err != nil {
		t.Fatalf("DialBind(tcp, [::]:0, v4) failed: %v", err)
	}
	c.Close()
	if seenNet != "tcp4" {
		t.Fatalf("DialBind(tcp, [::]:0, v4) Control network = %q, want %q", seenNet, "tcp4")
	}

	// Explicit "tcp4" must not be clobbered to "tcp".
	seenNet = ""
	c, err = d.DialBind("tcp4", "[::]:0", tcp4Ln.Addr().String())
	if err != nil {
		t.Fatalf("DialBind(tcp4, [::]:0, v4) failed: %v", err)
	}
	c.Close()
	if seenNet != "tcp4" {
		t.Fatalf("DialBind(tcp4, [::]:0, v4) Control network = %q, want %q", seenNet, "tcp4")
	}

	// Dual-stack "udp" with v6 local and v4 remote must bind v4 and dial udp4.
	seenNet = ""
	c, err = d.DialBind("udp", "[::]:0", udp4Pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialBind(udp, [::]:0, v4) failed: %v", err)
	}
	c.Close()
	if seenNet != "udp4" {
		t.Fatalf("DialBind(udp, [::]:0, v4) Control network = %q, want %q", seenNet, "udp4")
	}

	// Explicit "udp4" must not be clobbered to "udp".
	seenNet = ""
	c, err = d.DialBind("udp4", "[::]:0", udp4Pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialBind(udp4, [::]:0, v4) failed: %v", err)
	}
	c.Close()
	if seenNet != "udp4" {
		t.Fatalf("DialBind(udp4, [::]:0, v4) Control network = %q, want %q", seenNet, "udp4")
	}

	// IPv6 loopback tests (skip gracefully if IPv6 loopback is unavailable on host).
	if tcp6Ln, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer tcp6Ln.Close()
		go func() {
			for {
				c, err := tcp6Ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()

		seenNet = ""
		c, err = d.DialBind("tcp", "0.0.0.0:0", tcp6Ln.Addr().String())
		if err != nil {
			t.Fatalf("DialBind(tcp, 0.0.0.0:0, v6) failed: %v", err)
		}
		c.Close()
		if seenNet != "tcp6" {
			t.Fatalf("DialBind(tcp, 0.0.0.0:0, v6) Control network = %q, want %q", seenNet, "tcp6")
		}
	}

	if udp6Pc, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
		defer udp6Pc.Close()
		seenNet = ""
		c, err = d.DialBind("udp6", "0.0.0.0:0", udp6Pc.LocalAddr().String())
		if err != nil {
			t.Fatalf("DialBind(udp6, 0.0.0.0:0, v6) failed: %v", err)
		}
		c.Close()
		if seenNet != "udp6" {
			t.Fatalf("DialBind(udp6, 0.0.0.0:0, v6) Control network = %q, want %q", seenNet, "udp6")
		}
	}
}

func TestRDialDialBindHonorsContext(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	d := &RDial{
		owner:  "test-ctx",
		ctx:    ctx,
		dialer: &net.Dialer{},
	}

	c, err := d.DialBind("tcp", "0.0.0.0:0", ln.Addr().String())
	if c != nil {
		c.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialBind with canceled ctx err = %v, want context.Canceled", err)
	}
}

func TestDialTCPAndDialUDPNilGuards(t *testing.T) {
	raddrTCP := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}
	raddrUDP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	var nilDialer *RDial
	validDialer := &RDial{owner: "test", dialer: &net.Dialer{}}

	if _, err := DialTCP(nil, "tcp", nil, raddrTCP); !errors.Is(err, errNoDialer) {
		t.Fatalf("DialTCP(nil) err = %v, want %v", err, errNoDialer)
	}
	if _, err := nilDialer.DialTCP("tcp", nil, raddrTCP); !errors.Is(err, errNoDialer) {
		t.Fatalf("(*RDial)(nil).DialTCP err = %v, want %v", err, errNoDialer)
	}
	if _, err := DialUDP(nil, "udp", nil, raddrUDP); !errors.Is(err, errNoDialer) {
		t.Fatalf("DialUDP(nil) err = %v, want %v", err, errNoDialer)
	}
	if _, err := nilDialer.DialUDP("udp", nil, raddrUDP); !errors.Is(err, errNoDialer) {
		t.Fatalf("(*RDial)(nil).DialUDP err = %v, want %v", err, errNoDialer)
	}
	if _, err := DialTCP(validDialer, "tcp", nil, nil); !errors.Is(err, errNoRAddr) {
		t.Fatalf("DialTCP(nil raddr) err = %v, want %v", err, errNoRAddr)
	}
	if _, err := DialUDP(validDialer, "udp", nil, nil); !errors.Is(err, errNoRAddr) {
		t.Fatalf("DialUDP(nil raddr) err = %v, want %v", err, errNoRAddr)
	}
}
