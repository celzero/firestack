// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//     SPDX-License-Identifier: Apache-2.0
//     Copyright (c) 2026 ikea-meatballs/rethink-app-ts authors
//     (ProPlayerOfSPFS, npnpatidar)
//
//     Tailscale userspace networking patterns:
//     SPDX-License-Identifier: BSD-3-Clause
//     Copyright (c) Tailscale Inc & AUTHORS

package tailscale

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"tailscale.com/ipn"
)

func TestLoadOrCreateLogIdPersists(t *testing.T) {
	dir := t.TempDir()

	id1, err := loadOrCreateLogID(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}

	id2, err := loadOrCreateLogID(dir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}

	if id1 != id2 {
		t.Fatalf("log id not stable across loads: %v != %v", id1, id2)
	}
}

func TestLoadOrCreateLogIdNoDirGeneratesFresh(t *testing.T) {
	id, err := loadOrCreateLogID("")
	if err != nil {
		t.Fatalf("load with empty dir: %v", err)
	}
	if id.IsZero() {
		t.Fatal("expected non-zero generated log id")
	}
}

func TestDeadLogId(t *testing.T) {
	id := deadLogID()
	if id.IsZero() {
		t.Fatal("dead log id must not be zero")
	}
	txt, _ := id.MarshalText()
	if len(txt) == 0 {
		t.Fatal("dead log id must marshal")
	}
}

func TestStateDirIsCreated(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "nested", "ts")
	if _, err := loadOrCreateLogID(dir); err != nil {
		// creation of the log id may fail only if the dir cannot be made
		t.Logf("logid err: %v", err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("state dir not created: %v", err)
	}
}

func TestPeerMatchesQuery(t *testing.T) {
	tests := []struct {
		name  string
		host  string
		dns   string
		query string
		want  bool
	}{
		{"exact host", "alma", "alma.tailnet.ts.net.", "alma", true},
		{"exact dns", "alma", "alma.tailnet.ts.net.", "alma.tailnet.ts.net", true},
		{"exact dns trailing dot", "alma", "alma.tailnet.ts.net.", "alma.tailnet.ts.net.", true},
		{"case insensitive", "alma", "alma.tailnet.ts.net.", "ALMA.Tailnet.TS.net", true},
		{"label boundary", "alma", "alma.tailnet.ts.net.", "alma.tailnet", true},
		{"prefix is not a label", "alma-backup", "alma-backup.tailnet.ts.net.", "alma", false},
		{"host prefix is not a label", "alma-backup", "alma-backup.tailnet.ts.net.", "alma-backup", true},
		{"unrelated", "other", "other.example.com.", "alma", false},
		{"empty query", "alma", "alma.tailnet.ts.net.", "", false},
		{"partial label", "alma", "alma.tailnet.ts.net.", "alm", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := peerMatchesQuery(tt.host, tt.dns, tt.query); got != tt.want {
				t.Fatalf("peerMatchesQuery(%q, %q, %q) = %v, want %v",
					tt.host, tt.dns, tt.query, got, tt.want)
			}
		})
	}
}

func TestExitNodePrefsDisable(t *testing.T) {
	p := exitNodePrefs("", "")
	if !p.ExitNodeIDSet || p.Prefs.ExitNodeID != "" {
		t.Fatalf("disable: ExitNodeIDSet=%v ExitNodeID=%q", p.ExitNodeIDSet, p.Prefs.ExitNodeID)
	}
	if !p.ExitNodeIPSet || p.Prefs.ExitNodeIP.IsValid() {
		t.Fatalf("disable: ExitNodeIPSet=%v ExitNodeIP=%v", p.ExitNodeIPSet, p.Prefs.ExitNodeIP)
	}
	if !p.AutoExitNodeSet || p.Prefs.AutoExitNode != "" {
		t.Fatalf("disable: AutoExitNodeSet=%v AutoExitNode=%q", p.AutoExitNodeSet, p.Prefs.AutoExitNode)
	}
}

func TestExitNodePrefsAutoAny(t *testing.T) {
	for _, in := range []string{AutoAnyExitNode, "AUTO:ANY"} {
		p := exitNodePrefs(in, AutoAnyExitNode)
		if !p.AutoExitNodeSet || p.Prefs.AutoExitNode != ipn.AnyExitNode {
			t.Fatalf("%q: AutoExitNodeSet=%v AutoExitNode=%q", in, p.AutoExitNodeSet, p.Prefs.AutoExitNode)
		}
		if p.ExitNodeIDSet {
			t.Fatalf("%q: ExitNodeIDSet must stay unset for auto exit node", in)
		}
		if !p.ExitNodeIPSet || p.Prefs.ExitNodeIP.IsValid() {
			t.Fatalf("%q: ExitNodeIPSet=%v ExitNodeIP=%v", in, p.ExitNodeIPSet, p.Prefs.ExitNodeIP)
		}
	}
}

// ---- inbound TCP allowlist ----

func inboundDst(port uint16) netip.AddrPort {
	return netip.MustParseAddrPort(fmt.Sprintf("100.64.0.1:%d", port))
}

var inboundSrc = netip.MustParseAddrPort("100.64.0.2:40000")

// assertTCP checks every port in want with the given engine, expecting
// "forward" (nil handler, intercept=false) or "reject" (nil handler,
// intercept=true).
func assertTCP(t *testing.T, e *Engine, ports []uint16, forward bool) {
	t.Helper()
	for _, port := range ports {
		dst := inboundDst(port)
		handler, intercept := e.inboundTCPHandler(inboundSrc, dst)
		if handler != nil {
			t.Errorf("port %d: expected nil handler, got non-nil", port)
		}
		if forward && intercept {
			t.Errorf("port %d: expected intercept=false (forward to 127.0.0.1), got true", port)
		}
		if !forward && !intercept {
			t.Errorf("port %d: expected intercept=true (reject), got false", port)
		}
	}
}

func TestExitNodePrefsExplicitID(t *testing.T) {
	p := exitNodePrefs("alma", "n12345")
	if !p.ExitNodeIDSet || string(p.Prefs.ExitNodeID) != "n12345" {
		t.Fatalf("id: ExitNodeIDSet=%v ExitNodeID=%q", p.ExitNodeIDSet, p.Prefs.ExitNodeID)
	}
	if !p.ExitNodeIPSet || p.Prefs.ExitNodeIP.IsValid() {
		t.Fatalf("id: ExitNodeIPSet=%v ExitNodeIP=%v", p.ExitNodeIPSet, p.Prefs.ExitNodeIP)
	}
	// Unset on purpose: the backend clears automatic selection itself when
	// ExitNodeID is set, and only then keeps the requested ID.
	if p.AutoExitNodeSet || p.Prefs.AutoExitNode != "" {
		t.Fatalf("id: AutoExitNodeSet=%v AutoExitNode=%q", p.AutoExitNodeSet, p.Prefs.AutoExitNode)
	}
}

func TestExitNodePrefsExplicitIP(t *testing.T) {
	const ip = "100.64.0.7"
	p := exitNodePrefs(ip, ip)
	if !p.ExitNodeIPSet || p.Prefs.ExitNodeIP != netip.MustParseAddr(ip) {
		t.Fatalf("ip: ExitNodeIPSet=%v ExitNodeIP=%v", p.ExitNodeIPSet, p.Prefs.ExitNodeIP)
	}
	if !p.ExitNodeIDSet || p.Prefs.ExitNodeID != "" {
		t.Fatalf("ip: ExitNodeIDSet=%v ExitNodeID=%q", p.ExitNodeIDSet, p.Prefs.ExitNodeID)
	}
	// Unset on purpose: the backend clears automatic selection itself when
	// ExitNodeIP is set, and only then keeps the requested IP.
	if p.AutoExitNodeSet || p.Prefs.AutoExitNode != "" {
		t.Fatalf("ip: AutoExitNodeSet=%v AutoExitNode=%q", p.AutoExitNodeSet, p.Prefs.AutoExitNode)
	}
}

func TestRotatingWriterRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.log")
	w, err := newRotatingWriter(path, 100)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	defer w.Close()

	chunk := []byte(strings.Repeat("a", 60))
	if n, err := w.Write(chunk); err != nil || n != len(chunk) {
		t.Fatalf("first write: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated before threshold: %v", err)
	}

	if n, err := w.Write(chunk); err != nil || n != len(chunk) {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("read rotated: %v", err)
	}
	if string(rotated) != string(chunk) {
		t.Fatalf("rotated content = %q, want %q", rotated, chunk)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read current: %v", err)
	}
	if string(current) != string(chunk) {
		t.Fatalf("current content = %q, want %q", current, chunk)
	}

	if _, err := w.Write([]byte("tail")); err != nil {
		t.Fatalf("write after rotation: %v", err)
	}
	current, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read current after tail: %v", err)
	}
	if !strings.HasSuffix(string(current), "tail") {
		t.Fatalf("current content %q missing tail write", current)
	}
}

func TestRotatingWriterRecoversAfterRotationFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "engine.log")
	w, err := newRotatingWriter(path, 10)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	defer w.Close()

	first := []byte("0123456789")
	if n, err := w.Write(first); err != nil || n != len(first) {
		t.Fatalf("first write: n=%d err=%v", n, err)
	}

	// Block rotation: a non-empty directory at path.1 can neither be
	// removed nor replaced by the rename.
	blocker := path + ".1"
	if err := os.MkdirAll(filepath.Join(blocker, "keep"), 0o700); err != nil {
		t.Fatalf("block rotation: %v", err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write succeeded despite blocked rotation")
	}

	// The writer is not closed: once the blocker is gone the next write
	// reopens the file, retries the rotation, and resumes logging.
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatalf("unblock rotation: %v", err)
	}
	if n, err := w.Write([]byte("y")); err != nil || n != 1 {
		t.Fatalf("write after recovery: n=%d err=%v", n, err)
	}
	rotated, err := os.ReadFile(blocker)
	if err != nil {
		t.Fatalf("read rotated: %v", err)
	}
	if string(rotated) != string(first) {
		t.Fatalf("rotated content = %q, want %q", rotated, first)
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read current: %v", err)
	}
	if string(current) != "y" {
		t.Fatalf("current content = %q, want %q", current, "y")
	}
}

func TestRotatingWriterKeepsRotatedDataWhenReopenFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.log")
	w, err := newRotatingWriter(path, 10)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("0123456789")); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Simulate a rotation whose rename succeeded but whose reopen failed:
	// the data sits in path.1 and the writer holds no open file.
	w.mu.Lock()
	w.file.Close()
	w.file = nil
	if err := os.Rename(path, path+".1"); err != nil {
		w.mu.Unlock()
		t.Fatalf("rename: %v", err)
	}
	w.mu.Unlock()

	if n, err := w.Write([]byte("y")); err != nil || n != 1 {
		t.Fatalf("write after failed reopen: n=%d err=%v", n, err)
	}
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("read rotated: %v", err)
	}
	if string(rotated) != "0123456789" {
		t.Fatalf("rotated content = %q, want %q", rotated, "0123456789")
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read current: %v", err)
	}
	if string(current) != "y" {
		t.Fatalf("current content = %q, want %q", current, "y")
	}
}

func TestRotatingWriterRecoversAfterOpenFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "engine.log")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("make dir at log path: %v", err)
	}
	w := &rotatingWriter{path: path, maxBytes: 100}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write succeeded with a directory as log path")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove dir: %v", err)
	}
	if n, err := w.Write([]byte("x")); err != nil || n != 1 {
		t.Fatalf("write after recovery: n=%d err=%v", n, err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestRotatingWriterClosedIsTerminal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.log")
	w, err := newRotatingWriter(path, 100)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after close: err=%v, want os.ErrClosed", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := w.Write([]byte("x")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after second close: err=%v, want os.ErrClosed", err)
	}
}

func TestRotatingWriterConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.log")
	w, err := newRotatingWriter(path, 1024)
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}

	payload := []byte(strings.Repeat("x", 16))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if n, err := w.Write(payload); err != nil || n != len(payload) {
					t.Errorf("concurrent write: n=%d err=%v", n, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	for _, p := range []string{path, path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Size() == 0 {
			t.Fatalf("%s is empty after concurrent writes", p)
		}
	}
}

func TestConnSetTracksAndRemoves(t *testing.T) {
	set := &connSet{}
	conn, peer := net.Pipe()
	defer peer.Close()
	tc := &trackedConn{Conn: conn, set: set}
	if !set.add(tc) {
		t.Fatal("add failed on open set")
	}
	if got := set.count(); got != 1 {
		t.Fatalf("count = %d, want 1", got)
	}
	if err := tc.Close(); err != nil {
		t.Fatalf("close tracked conn: %v", err)
	}
	if got := set.count(); got != 0 {
		t.Fatalf("count after close = %d, want 0", got)
	}
}

func TestConnSetCloseAll(t *testing.T) {
	set := &connSet{}
	conn, peer := net.Pipe()
	tc := &trackedConn{Conn: conn, set: set}
	if !set.add(tc) {
		t.Fatal("add failed on open set")
	}
	set.closeAll()
	if got := set.count(); got != 0 {
		t.Fatalf("count after closeAll = %d, want 0", got)
	}
	buf := make([]byte, 1)
	if _, err := peer.Read(buf); err == nil {
		t.Fatal("peer read succeeded, want closed pipe")
	}
	peer.Close()

	other, otherPeer := net.Pipe()
	defer otherPeer.Close()
	if set.add(&trackedConn{Conn: other, set: set}) {
		t.Fatal("add succeeded on closed set")
	}
	other.Close()
}

func TestTrackingListenerTracksAcceptedConns(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	set := &connSet{}
	ln := &trackingListener{Listener: raw, conns: set}
	defer ln.Close()

	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	accept := func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}

	go accept()
	client1, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	a := <-ch
	if a.err != nil {
		t.Fatalf("accept 1: %v", a.err)
	}
	if got := set.count(); got != 1 {
		t.Fatalf("count after accept = %d, want 1", got)
	}
	a.conn.Close()
	if got := set.count(); got != 0 {
		t.Fatalf("count after conn close = %d, want 0", got)
	}
	client1.Close()

	go accept()
	client2, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	a = <-ch
	if a.err != nil {
		t.Fatalf("accept 2: %v", a.err)
	}
	set.closeAll()
	if got := set.count(); got != 0 {
		t.Fatalf("count after closeAll = %d, want 0", got)
	}
	client2.Close()

	go accept()
	client3, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatalf("dial 3: %v", err)
	}
	a = <-ch
	if a.err == nil {
		a.conn.Close()
		t.Fatal("accept succeeded after closeAll, want rejection")
	}
	if !errors.Is(a.err, net.ErrClosed) {
		t.Fatalf("accept error = %v, want net.ErrClosed", a.err)
	}
	client3.Close()
}

func TestStopIdempotentOnUnstartedEngine(t *testing.T) {
	e := &Engine{}
	e.Stop()
	if !e.stopped {
		t.Fatal("Stop on unstarted engine must mark it stopped")
	}
	e.Stop() // must not panic or block
	if err := e.Start("", "", ""); err == nil || !strings.Contains(err.Error(), "engine already stopped") {
		t.Fatalf("Start after Stop = %v, want engine already stopped", err)
	}
}

func TestInboundTCPHandlerDefaultsToRejectAll(t *testing.T) {
	// zero-value engine: nil atomic pointer, must reject everything
	assertTCP(t, &Engine{}, []uint16{12070, 12100, 12108, 8080, 1053, 1055, 22, 80, 443, 0, 65535}, false)

	// same after explicit construction via NewEngine-style empty allowlist
	e := &Engine{}
	if err := e.SetInboundTCPPorts(""); err != nil {
		t.Fatalf("empty spec: %v", err)
	}
	assertTCP(t, e, []uint16{12070, 12100, 12108, 8080, 1053, 1055, 22, 80, 443, 0, 65535}, false)
}

func TestInboundTCPHandlerAllowsConfiguredRange(t *testing.T) {
	e := &Engine{}
	if err := e.SetInboundTCPPorts("12070-12108"); err != nil {
		t.Fatalf("set range: %v", err)
	}
	assertTCP(t, e, []uint16{12070, 12100, 12108}, true)
	assertTCP(t, e, []uint16{12069, 12109, 8080, 1053, 1055}, false)
}

func TestInboundTCPHandlerAllowsListWithSpaces(t *testing.T) {
	e := &Engine{}
	if err := e.SetInboundTCPPorts("12070-12108, 8080"); err != nil {
		t.Fatalf("set list: %v", err)
	}
	assertTCP(t, e, []uint16{12070, 12100, 12108, 8080}, true)
	assertTCP(t, e, []uint16{12069, 12109, 8079, 8081, 1053, 1055}, false)
}

func TestSetInboundTCPPortsRejectsReservedPortsAndKeepsPrevious(t *testing.T) {
	for _, spec := range []string{"1053", "1055", "1050-1060", "1000-2000", "1053-1060"} {
		e := &Engine{}
		if err := e.SetInboundTCPPorts("12070-12108"); err != nil {
			t.Fatalf("seed allowlist: %v", err)
		}
		err := e.SetInboundTCPPorts(spec)
		if err == nil {
			t.Fatalf("spec %q: expected error, got nil", spec)
		}
		if !strings.Contains(err.Error(), "reserved") {
			t.Errorf("spec %q: error should name the reserved port, got %v", spec, err)
		}
		// previous allowlist untouched
		assertTCP(t, e, []uint16{12070, 12100, 12108}, true)
	}
}

func TestSetInboundTCPPortsRejectsMalformedAndKeepsPrevious(t *testing.T) {
	for _, spec := range []string{
		"abc", "0", "65536", "12108-12070", "12070-", "-12108",
		"12070,", ",12100", "1-2-3", "12a", "1,,2", "-", "",
	} {
		if spec == "" {
			continue // empty is valid (clears); covered separately
		}
		e := &Engine{}
		if err := e.SetInboundTCPPorts("12070-12108"); err != nil {
			t.Fatalf("seed allowlist: %v", err)
		}
		if err := e.SetInboundTCPPorts(spec); err == nil {
			t.Errorf("spec %q: expected error, got nil", spec)
		}
		// previous allowlist untouched
		assertTCP(t, e, []uint16{12070, 12100, 12108}, true)
		assertTCP(t, e, []uint16{8080}, false)
	}
}

func TestSetInboundTCPPortsClearRestoresRejectAll(t *testing.T) {
	for _, spec := range []string{"", "   ", "\t\n"} {
		e := &Engine{}
		if err := e.SetInboundTCPPorts("12070-12108,8080"); err != nil {
			t.Fatalf("seed allowlist: %v", err)
		}
		if err := e.SetInboundTCPPorts(spec); err != nil {
			t.Fatalf("spec %q: expected nil, got %v", spec, err)
		}
		assertTCP(t, e, []uint16{12070, 12100, 12108, 8080, 1053, 1055}, false)
	}
}

func TestInboundTCPHandlerTakesLiveUpdates(t *testing.T) {
	e := &Engine{}
	// handler captured before any allowlist exists (as NewEngine installs it)
	h := e.inboundTCPHandler
	if _, intercept := h(inboundSrc, inboundDst(12100)); !intercept {
		t.Fatal("expected reject before any allowlist is set")
	}
	if err := e.SetInboundTCPPorts("12100"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if _, intercept := h(inboundSrc, inboundDst(12100)); intercept {
		t.Fatal("expected the same handler to see the updated allowlist")
	}
}

func TestInboundUDPHandlerAlwaysDenies(t *testing.T) {
	e := &Engine{}
	if err := e.SetInboundTCPPorts("12070-12108,8080"); err != nil {
		t.Fatalf("set: %v", err)
	}
	for _, port := range []uint16{1053, 1055, 12070, 12100, 12108, 53} {
		dst := inboundDst(port)
		handler, intercept := inboundUDPHandler(inboundSrc, dst)
		if handler != nil {
			t.Errorf("port %d: expected nil handler, got non-nil", port)
		}
		if !intercept {
			t.Errorf("port %d: expected intercept=true (reject), got false", port)
		}
	}
}

// ---- parseInboundTCPPorts ----

func TestParseInboundTCPPortsEmpty(t *testing.T) {
	for _, spec := range []string{"", "   ", "\t"} {
		ranges, err := parseInboundTCPPorts(spec)
		if err != nil {
			t.Fatalf("spec %q: unexpected err %v", spec, err)
		}
		if len(ranges) != 0 {
			t.Fatalf("spec %q: expected no ranges, got %v", spec, ranges)
		}
	}
}

func TestParseInboundTCPPortsValid(t *testing.T) {
	tests := []struct {
		spec string
		want []portRange
	}{
		{"12100", []portRange{{12100, 12100}}},
		{"12070-12108", []portRange{{12070, 12108}}},
		{" 12070-12108, 8080 ", []portRange{{12070, 12108}, {8080, 8080}}},
		{"1-1,65535", []portRange{{1, 1}, {65535, 65535}}},
		{"80,443,8080-8090", []portRange{{80, 80}, {443, 443}, {8080, 8090}}},
	}
	for _, tc := range tests {
		got, err := parseInboundTCPPorts(tc.spec)
		if err != nil {
			t.Fatalf("spec %q: unexpected err %v", tc.spec, err)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("spec %q: got %v, want %v", tc.spec, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("spec %q: range %d = %v, want %v", tc.spec, i, got[i], tc.want[i])
			}
		}
	}
}

func TestParseInboundTCPPortsInvalid(t *testing.T) {
	for _, spec := range []string{
		"abc", "0", "65536", "12108-12070", "12070-", "-12108",
		"12070,", ",12100", "1-2-3", "12a", "1,,2", "-", "1053",
		"1055", "1050-1060", "0-100", "70000",
	} {
		if _, err := parseInboundTCPPorts(spec); err == nil {
			t.Errorf("spec %q: expected error, got nil", spec)
		}
	}
}

func TestParseInboundTCPPortsReservedNamesPort(t *testing.T) {
	for _, spec := range []string{"1053", "1055", "1050-1060"} {
		_, err := parseInboundTCPPorts(spec)
		if err == nil {
			t.Fatalf("spec %q: expected error, got nil", spec)
		}
		if !strings.Contains(err.Error(), "reserved") {
			t.Errorf("spec %q: error should name the reserved port, got %v", spec, err)
		}
	}
}
