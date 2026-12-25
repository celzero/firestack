// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/core/wire"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func buildEcho4(t *testing.T, src, dst netip.Addr, id, seq uint16, data []byte) []byte {
	t.Helper()
	payload := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(payload[0:2], id)
	binary.BigEndian.PutUint16(payload[2:4], seq)
	copy(payload[4:], data)
	hdr := wire.ICMP4Header{
		IP4Header: wire.IP4Header{
			IPProto: wire.ICMPv4,
			IPID:    0x1234,
			Src:     src,
			Dst:     dst,
		},
		Type: wire.ICMP4EchoRequest,
		Code: wire.ICMP4NoCode,
	}
	return wire.Generate(hdr, payload)
}

func buildEcho6(t *testing.T, src, dst netip.Addr, id, seq uint16, data []byte) []byte {
	t.Helper()
	payload := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(payload[0:2], id)
	binary.BigEndian.PutUint16(payload[2:4], seq)
	copy(payload[4:], data)
	hdr := wire.ICMP6Header{
		IP6Header: wire.IP6Header{
			IPProto: wire.ICMPv6,
			IPID:    0x12345,
			Src:     src,
			Dst:     dst,
		},
		Type: wire.ICMP6EchoRequest,
		Code: wire.ICMP6NoCode,
	}
	return wire.Generate(hdr, payload)
}

func TestEchoReply4(t *testing.T) {
	var r icmpResponder
	src := netip.MustParseAddr("10.0.0.2")
	dst := netip.MustParseAddr("1.1.1.1")
	raw := buildEcho4(t, src, dst, 0xabcd, 7, []byte("hello-v4"))

	parsed := new(wire.Parsed)
	parsed.Decode(raw)
	d, truncated := parsed.Payload()
	if truncated {
		t.Fatalf("unexpected truncated payload")
	}

	// ok=true -> ICMPv4 Echo Reply
	resp, proto, l4proto, _, err := r.echoReply(parsed, d, true)
	if err != nil {
		t.Fatalf("echoReply(ok=true) err: %v", err)
	}
	if proto != header.IPv4ProtocolNumber || l4proto != header.ICMPv4ProtocolNumber {
		t.Fatalf("unexpected proto/l4proto: %d/%d", proto, l4proto)
	}
	ip4 := header.IPv4(resp)
	if ip4.SourceAddress().As4() != dst.As4() || ip4.DestinationAddress().As4() != src.As4() {
		t.Fatalf("unexpected addrs: %s -> %s", ip4.SourceAddress(), ip4.DestinationAddress())
	}
	icmp4 := header.ICMPv4(ip4.Payload())
	if icmp4.Type() != header.ICMPv4EchoReply || icmp4.Code() != 0 {
		t.Fatalf("unexpected type/code: %d/%d", icmp4.Type(), icmp4.Code())
	}
	if !bytes.Equal(icmp4[4:], d) {
		t.Fatalf("echo reply payload mismatch: got %x want %x", icmp4[4:], d)
	}
	if sum := checksum.Checksum(icmp4, 0); sum != 0xffff {
		t.Fatalf("invalid ICMPv4 echo reply checksum: 0x%04x", sum)
	}

	// ok=false -> RFC 1812 ICMPv4 Destination Unreachable
	resp, proto, l4proto, _, err = r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply(ok=false) err: %v", err)
	}
	if proto != header.IPv4ProtocolNumber || l4proto != header.ICMPv4ProtocolNumber {
		t.Fatalf("unexpected proto/l4proto: %d/%d", proto, l4proto)
	}
	ip4 = header.IPv4(resp)
	if ip4.SourceAddress().As4() != dst.As4() || ip4.DestinationAddress().As4() != src.As4() {
		t.Fatalf("unexpected addrs: %s -> %s", ip4.SourceAddress(), ip4.DestinationAddress())
	}
	icmp4 = header.ICMPv4(ip4.Payload())
	if icmp4.Type() != header.ICMPv4DstUnreachable || icmp4.Code() != header.ICMPv4HostUnreachable {
		t.Fatalf("unexpected type/code: %d/%d", icmp4.Type(), icmp4.Code())
	}
	if !bytes.Equal(icmp4[4:8], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 4 zero unused bytes, got %x", icmp4[4:8])
	}
	if !bytes.Equal(icmp4[8:], raw) {
		t.Fatalf("quoted original IPv4 packet mismatch: got %d bytes, want %d bytes", len(icmp4[8:]), len(raw))
	}
	if sum := checksum.Checksum(icmp4, 0); sum != 0xffff {
		t.Fatalf("invalid ICMPv4 unreachable checksum: 0x%04x", sum)
	}
}

func TestEchoReply4UnreachableClampAndTrailingPad(t *testing.T) {
	var r icmpResponder
	src := netip.MustParseAddr("10.0.0.2")
	dst := netip.MustParseAddr("8.8.8.8")
	largeData := bytes.Repeat([]byte{0x5a}, 700)
	raw := buildEcho4(t, src, dst, 0x1111, 2, largeData)

	parsed := new(wire.Parsed)
	parsed.Decode(raw)
	d, _ := parsed.Payload()

	resp, _, _, _, err := r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply err: %v", err)
	}
	if len(resp) != header.IPv4MinimumProcessableDatagramSize {
		t.Fatalf("expected clamped IPv4 packet size %d, got %d", header.IPv4MinimumProcessableDatagramSize, len(resp))
	}
	icmp4 := header.ICMPv4(header.IPv4(resp).Payload())
	if !bytes.Equal(icmp4[4:8], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 4 zero unused bytes, got %x", icmp4[4:8])
	}
	wantQuoteLen := header.IPv4MinimumProcessableDatagramSize - header.IPv4MinimumSize - header.ICMPv4MinimumSize
	if !bytes.Equal(icmp4[8:], raw[:wantQuoteLen]) {
		t.Fatalf("clamped quoted IPv4 bytes mismatch")
	}
	if sum := checksum.Checksum(icmp4, 0); sum != 0xffff {
		t.Fatalf("invalid ICMPv4 clamped unreachable checksum: 0x%04x", sum)
	}

	// Trailing padding beyond IPv4 TotalLength must not be quoted.
	small := buildEcho4(t, src, dst, 0x2222, 3, []byte("short"))
	padded := append(append([]byte(nil), small...), bytes.Repeat([]byte{0xff}, 32)...)
	parsed.Decode(padded)
	d, _ = parsed.Payload()
	resp, _, _, _, err = r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply padded err: %v", err)
	}
	icmp4 = header.ICMPv4(header.IPv4(resp).Payload())
	if !bytes.Equal(icmp4[8:], small) {
		t.Fatalf("expected quoted packet len %d without padding, got %d", len(small), len(icmp4[8:]))
	}
}

func TestEchoReply6(t *testing.T) {
	var r icmpResponder
	src := netip.MustParseAddr("fd00::2")
	dst := netip.MustParseAddr("2606:4700:4700::1111")
	raw := buildEcho6(t, src, dst, 0xbeef, 9, []byte("hello-v6"))

	parsed := new(wire.Parsed)
	parsed.Decode(raw)
	d, truncated := parsed.Payload()
	if truncated {
		t.Fatalf("unexpected truncated payload")
	}

	// ok=true -> ICMPv6 Echo Reply
	resp, proto, l4proto, _, err := r.echoReply(parsed, d, true)
	if err != nil {
		t.Fatalf("echoReply(ok=true) err: %v", err)
	}
	if proto != header.IPv6ProtocolNumber || l4proto != header.ICMPv6ProtocolNumber {
		t.Fatalf("unexpected proto/l4proto: %d/%d", proto, l4proto)
	}
	ip6 := header.IPv6(resp)
	if ip6.SourceAddress().As16() != dst.As16() || ip6.DestinationAddress().As16() != src.As16() {
		t.Fatalf("unexpected addrs: %s -> %s", ip6.SourceAddress(), ip6.DestinationAddress())
	}
	icmp6 := header.ICMPv6(ip6.Payload())
	if icmp6.Type() != header.ICMPv6EchoReply || icmp6.Code() != 0 {
		t.Fatalf("unexpected type/code: %d/%d", icmp6.Type(), icmp6.Code())
	}
	if !bytes.Equal(icmp6[4:], d) {
		t.Fatalf("echo reply payload mismatch: got %x want %x", icmp6[4:], d)
	}
	full := checksum.Combine(
		header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, ip6.SourceAddress(), ip6.DestinationAddress(), uint16(len(icmp6))),
		checksum.Checksum(icmp6, 0),
	)
	if full != 0xffff {
		t.Fatalf("invalid ICMPv6 echo reply checksum: full=0x%04x", full)
	}

	// ok=false -> RFC 4443 ICMPv6 Destination Unreachable
	resp, proto, l4proto, _, err = r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply(ok=false) err: %v", err)
	}
	if proto != header.IPv6ProtocolNumber || l4proto != header.ICMPv6ProtocolNumber {
		t.Fatalf("unexpected proto/l4proto: %d/%d", proto, l4proto)
	}
	ip6 = header.IPv6(resp)
	icmp6 = header.ICMPv6(ip6.Payload())
	if icmp6.Type() != header.ICMPv6DstUnreachable || icmp6.Code() != header.ICMPv6NetworkUnreachable {
		t.Fatalf("unexpected type/code: %d/%d", icmp6.Type(), icmp6.Code())
	}
	if !bytes.Equal(icmp6[4:8], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 4 zero unused bytes, got %x", icmp6[4:8])
	}
	if !bytes.Equal(icmp6[8:], raw) {
		t.Fatalf("quoted original IPv6 packet mismatch: got %d bytes, want %d bytes", len(icmp6[8:]), len(raw))
	}
	full = checksum.Combine(
		header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, ip6.SourceAddress(), ip6.DestinationAddress(), uint16(len(icmp6))),
		checksum.Checksum(icmp6, 0),
	)
	if full != 0xffff {
		t.Fatalf("invalid ICMPv6 unreachable checksum: full=0x%04x", full)
	}
}

func TestEchoReply6UnreachableClampAndTrailingPad(t *testing.T) {
	var r icmpResponder
	src := netip.MustParseAddr("fd00::2")
	dst := netip.MustParseAddr("2001:4860:4860::8888")
	largeData := bytes.Repeat([]byte{0xa5}, 1500)
	raw := buildEcho6(t, src, dst, 0x3333, 4, largeData)

	parsed := new(wire.Parsed)
	parsed.Decode(raw)
	d, _ := parsed.Payload()

	resp, _, _, _, err := r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply err: %v", err)
	}
	if len(resp) != header.IPv6MinimumMTU {
		t.Fatalf("expected clamped IPv6 packet size %d, got %d", header.IPv6MinimumMTU, len(resp))
	}
	ip6 := header.IPv6(resp)
	icmp6 := header.ICMPv6(ip6.Payload())
	if !bytes.Equal(icmp6[4:8], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 4 zero unused bytes, got %x", icmp6[4:8])
	}
	wantQuoteLen := header.IPv6MinimumMTU - header.IPv6FixedHeaderSize - header.ICMPv6ErrorHeaderSize
	if !bytes.Equal(icmp6[8:], raw[:wantQuoteLen]) {
		t.Fatalf("clamped quoted IPv6 bytes mismatch")
	}
	full := checksum.Combine(
		header.PseudoHeaderChecksum(header.ICMPv6ProtocolNumber, ip6.SourceAddress(), ip6.DestinationAddress(), uint16(len(icmp6))),
		checksum.Checksum(icmp6, 0),
	)
	if full != 0xffff {
		t.Fatalf("invalid ICMPv6 clamped unreachable checksum: full=0x%04x", full)
	}

	// Trailing padding beyond IPv6 PayloadLength must not be quoted.
	small := buildEcho6(t, src, dst, 0x4444, 5, []byte("short6"))
	padded := append(append([]byte(nil), small...), bytes.Repeat([]byte{0xee}, 32)...)
	parsed.Decode(padded)
	d, _ = parsed.Payload()
	resp, _, _, _, err = r.echoReply(parsed, d, false)
	if err != nil {
		t.Fatalf("echoReply padded err: %v", err)
	}
	icmp6 = header.ICMPv6(header.IPv6(resp).Payload())
	if !bytes.Equal(icmp6[8:], small) {
		t.Fatalf("expected quoted packet len %d without padding, got %d", len(small), len(icmp6[8:]))
	}
}

func TestEchoReplyUnreachableSuppressesMalformedAndMulticast(t *testing.T) {
	var r icmpResponder
	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "v4 multicast dst",
			raw:  buildEcho4(t, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("224.0.0.1"), 1, 1, []byte("x")),
		},
		{
			name: "v4 broadcast dst",
			raw:  buildEcho4(t, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("255.255.255.255"), 1, 1, []byte("x")),
		},
		{
			name: "v4 unspecified src",
			raw:  buildEcho4(t, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("1.1.1.1"), 1, 1, []byte("x")),
		},
		{
			name: "v6 multicast dst",
			raw:  buildEcho6(t, netip.MustParseAddr("fd00::2"), netip.MustParseAddr("ff02::1"), 1, 1, []byte("x")),
		},
		{
			name: "v6 unspecified src",
			raw:  buildEcho6(t, netip.MustParseAddr("::"), netip.MustParseAddr("2606:4700:4700::1111"), 1, 1, []byte("x")),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed := new(wire.Parsed)
			parsed.Decode(tc.raw)
			d, _ := parsed.Payload()
			resp, _, _, _, err := r.echoReply(parsed, d, false)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if len(resp) != 0 {
				t.Fatalf("expected suppressed reply, got %d bytes", len(resp))
			}
		})
	}

	// Short/truncated original packet (< IPv4 header + 8 bytes L4) must suppress reply.
	shortV4 := buildEcho4(t, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("1.1.1.1"), 1, 1, nil)
	parsed := new(wire.Parsed)
	parsed.DecodeTrunc(shortV4[:header.IPv4MinimumSize+4], true)
	if got := icmpUnreachablePayload(parsed, header.IPv4MinimumProcessableDatagramSize, wire.IP4HeaderLength, header.IPv4MinimumSize+header.ICMPv4MinimumErrorPayloadSize); len(got) != 0 {
		t.Fatalf("expected nil payload for truncated v4 packet, got %d bytes", len(got))
	}

	// Short/truncated IPv6 packet (< IPv6 header) must suppress reply.
	shortV6 := buildEcho6(t, netip.MustParseAddr("fd00::2"), netip.MustParseAddr("2606:4700:4700::1111"), 1, 1, nil)
	parsed.DecodeTrunc(shortV6[:header.IPv6MinimumSize-4], true)
	if got := icmpUnreachablePayload(parsed, header.IPv6MinimumMTU, wire.IP6HeaderLength, header.IPv6MinimumSize); len(got) != 0 {
		t.Fatalf("expected nil payload for truncated v6 packet, got %d bytes", len(got))
	}
}
