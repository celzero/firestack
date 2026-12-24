// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/celzero/firestack/intra/log"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestIsRouteTeardownErr(t *testing.T) {
	if isRouteTeardownErr(nil) {
		t.Fatalf("isRouteTeardownErr(nil) = true, want false")
	}
	if !isRouteTeardownErr(&tcpip.ErrInvalidEndpointState{}) {
		t.Fatalf("isRouteTeardownErr(ErrInvalidEndpointState) = false, want true")
	}
	if isRouteTeardownErr(&tcpip.ErrNoBufferSpace{}) {
		t.Fatalf("isRouteTeardownErr(ErrNoBufferSpace) = true, want false")
	}
}

func TestLogeDowngradesTeardownErrors(t *testing.T) {
	tests := []struct {
		name string
		err  tcpip.Error
		want log.LogFn
	}{
		{name: "nil uses verbose", err: nil, want: log.V},
		{name: "invalid endpoint state uses debug", err: &tcpip.ErrInvalidEndpointState{}, want: log.D},
		{name: "other error uses error", err: &tcpip.ErrNoBufferSpace{}, want: log.E},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPtr := reflect.ValueOf(loge(tc.err)).Pointer()
			wantPtr := reflect.ValueOf(tc.want).Pointer()
			if gotPtr != wantPtr {
				t.Fatalf("loge(%v) returned unexpected log function", tc.err)
			}
		})
	}
}

func TestIcmpErr4PrependsIPHeader(t *testing.T) {
	const nicID = tcpip.NICID(1)
	localAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	remoteAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	ep := channel.New(1, 1500, "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: localAddr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	origPayload := []byte("ping")
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
		Payload:            buffer.MakeWithData(origPayload),
	})
	defer pkt.DecRef()
	pkt.NICID = nicID
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.TransportProtocolNumber = header.ICMPv4ProtocolNumber

	origICMP := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	origICMP.SetType(header.ICMPv4Echo)
	origICMP.SetCode(0)
	origICMP.SetIdent(0x1234)
	origICMP.SetSequence(1)
	origICMP.SetChecksum(header.ICMPv4Checksum(origICMP, pkt.Data().Checksum()))

	origIP := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	origIP.Encode(&header.IPv4Fields{
		TotalLength: uint16(pkt.Size()),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     remoteAddr,
		DstAddr:     localAddr,
	})
	origIP.SetChecksum(^origIP.CalculateChecksum())
	origWire := pkt.ToView()
	defer origWire.Release()

	f := newIcmpForwarder("test", s, nil)
	if err := f.icmpErr4(pkt, header.ICMPv4DstUnreachable, header.ICMPv4HostUnreachable); err != nil {
		t.Fatalf("icmpErr4: %v", err)
	}

	outPkt := ep.Read()
	if outPkt == nil {
		t.Fatal("expected emitted ICMPv4 error packet, got nil")
	}
	defer outPkt.DecRef()

	outView := outPkt.ToView()
	defer outView.Release()
	wire := outView.AsSlice()

	if len(wire) < header.IPv4MinimumSize+header.ICMPv4MinimumSize+origWire.Size() {
		t.Fatalf("emitted packet too short: got %d bytes", len(wire))
	}
	outIP := header.IPv4(wire)
	if got := outIP.SourceAddress(); got != localAddr {
		t.Fatalf("outer IPv4 src = %s, want %s", got, localAddr)
	}
	if got := outIP.DestinationAddress(); got != remoteAddr {
		t.Fatalf("outer IPv4 dst = %s, want %s", got, remoteAddr)
	}
	if got := tcpip.TransportProtocolNumber(outIP.Protocol()); got != header.ICMPv4ProtocolNumber {
		t.Fatalf("outer IPv4 proto = %d, want %d", got, header.ICMPv4ProtocolNumber)
	}

	ipHdrLen := int(outIP.HeaderLength())
	icmpBytes := wire[ipHdrLen:]
	outICMP := header.ICMPv4(icmpBytes)
	if got := outICMP.Type(); got != header.ICMPv4DstUnreachable {
		t.Fatalf("ICMPv4 type = %d, want %d", got, header.ICMPv4DstUnreachable)
	}
	if got := outICMP.Code(); got != header.ICMPv4HostUnreachable {
		t.Fatalf("ICMPv4 code = %d, want %d", got, header.ICMPv4HostUnreachable)
	}
	if got := checksum.Checksum(icmpBytes, 0); got != 0xffff {
		t.Fatalf("ICMPv4 checksum verification = %#x, want 0xffff", got)
	}
	if got := icmpBytes[header.ICMPv4MinimumSize:]; !bytes.Equal(got, origWire.AsSlice()) {
		t.Fatalf("ICMPv4 quoted payload mismatch:\n got: %x\nwant: %x", got, origWire.AsSlice())
	}
}

func TestIcmpErr6PrependsIPHeader(t *testing.T) {
	const nicID = tcpip.NICID(1)
	localAddr := tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	remoteAddr := tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv6.NewProtocol},
	})
	ep := channel.New(1, 1500, "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: localAddr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: nicID}})

	origPayload := []byte("ping")
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv6MinimumSize + header.ICMPv6EchoMinimumSize,
		Payload:            buffer.MakeWithData(origPayload),
	})
	defer pkt.DecRef()
	pkt.NICID = nicID
	pkt.NetworkProtocolNumber = ipv6.ProtocolNumber
	pkt.TransportProtocolNumber = header.ICMPv6ProtocolNumber

	origICMP := header.ICMPv6(pkt.TransportHeader().Push(header.ICMPv6EchoMinimumSize))
	origICMP.SetType(header.ICMPv6EchoRequest)
	origICMP.SetCode(0)
	origICMP.SetIdent(0x5678)
	origICMP.SetSequence(2)
	origICMP.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      origICMP,
		Src:         remoteAddr,
		Dst:         localAddr,
		PayloadCsum: pkt.Data().Checksum(),
		PayloadLen:  pkt.Data().Size(),
	}))

	origIP := header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize))
	origIP.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6EchoMinimumSize + len(origPayload)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           remoteAddr,
		DstAddr:           localAddr,
	})
	origWire := pkt.ToView()
	defer origWire.Release()

	f := newIcmpForwarder("test", s, nil)
	id := stack.TransportEndpointID{
		LocalAddress:  localAddr,
		RemoteAddress: remoteAddr,
	}
	if err := f.icmpErr6(id, pkt, header.ICMPv6DstUnreachable, header.ICMPv6NetworkUnreachable); err != nil {
		t.Fatalf("icmpErr6: %v", err)
	}

	outPkt := ep.Read()
	if outPkt == nil {
		t.Fatal("expected emitted ICMPv6 error packet, got nil")
	}
	defer outPkt.DecRef()

	outView := outPkt.ToView()
	defer outView.Release()
	wire := outView.AsSlice()

	if len(wire) < header.IPv6MinimumSize+header.ICMPv6ErrorHeaderSize+origWire.Size() {
		t.Fatalf("emitted packet too short: got %d bytes", len(wire))
	}
	outIP := header.IPv6(wire)
	if got := outIP.SourceAddress(); got != localAddr {
		t.Fatalf("outer IPv6 src = %s, want %s", got, localAddr)
	}
	if got := outIP.DestinationAddress(); got != remoteAddr {
		t.Fatalf("outer IPv6 dst = %s, want %s", got, remoteAddr)
	}
	if got := outIP.TransportProtocol(); got != header.ICMPv6ProtocolNumber {
		t.Fatalf("outer IPv6 next header = %d, want %d", got, header.ICMPv6ProtocolNumber)
	}

	icmpBytes := wire[header.IPv6MinimumSize:]
	outICMP := header.ICMPv6(icmpBytes)
	if got := outICMP.Type(); got != header.ICMPv6DstUnreachable {
		t.Fatalf("ICMPv6 type = %d, want %d", got, header.ICMPv6DstUnreachable)
	}
	if got := outICMP.Code(); got != header.ICMPv6NetworkUnreachable {
		t.Fatalf("ICMPv6 code = %d, want %d", got, header.ICMPv6NetworkUnreachable)
	}
	payload := icmpBytes[header.ICMPv6ErrorHeaderSize:]
	wantCsum := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      icmpBytes[:header.ICMPv6ErrorHeaderSize],
		Src:         localAddr,
		Dst:         remoteAddr,
		PayloadCsum: checksum.Checksum(payload, 0),
		PayloadLen:  len(payload),
	})
	if got := outICMP.Checksum(); got != wantCsum {
		t.Fatalf("ICMPv6 checksum = %#x, want %#x", got, wantCsum)
	}
	if !bytes.Equal(payload, origWire.AsSlice()) {
		t.Fatalf("ICMPv6 quoted payload mismatch:\n got: %x\nwant: %x", payload, origWire.AsSlice())
	}
}
