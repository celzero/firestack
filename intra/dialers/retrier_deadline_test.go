// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dialers

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
)

type mockRetrierConn struct {
	mu             sync.Mutex
	readChunks     [][]byte
	readIdx        int
	written        bytes.Buffer
	readDeadlines  []time.Time
	writeDeadlines []time.Time
	closed         bool
}

func (c *mockRetrierConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readIdx >= len(c.readChunks) {
		return 0, io.EOF
	}
	chunk := c.readChunks[c.readIdx]
	c.readIdx++
	n := copy(b, chunk)
	return n, nil
}

func (c *mockRetrierConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.Write(b)
}

func (c *mockRetrierConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *mockRetrierConn) CloseRead() error  { return nil }
func (c *mockRetrierConn) CloseWrite() error { return nil }

func (c *mockRetrierConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
}

func (c *mockRetrierConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

func (c *mockRetrierConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *mockRetrierConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlines = append(c.readDeadlines, t)
	c.mu.Unlock()
	return nil
}

func (c *mockRetrierConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadlines = append(c.writeDeadlines, t)
	c.mu.Unlock()
	return nil
}

func newTestRetrier(c protect.Conn, completed bool) *retrier {
	r := &retrier{
		dialers:    []protect.RDialer{&protect.RDial{}},
		dialerOpts: settings.GetDialerOpts(),
		raddr:      &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80},
		maxRetries: 2,
		conn:       c,
		retryDone:  core.NewSigCond(),
	}
	if completed {
		r.retryDone.Signal()
	}
	return r
}

func TestRetrierReappliesDeadlinesOnReadAndWrite(t *testing.T) {
	t.Run("read_and_write_reapply_deadlines_after_retry_complete", func(t *testing.T) {
		mc := &mockRetrierConn{
			readChunks: [][]byte{[]byte("one"), []byte("two")},
		}
		r := newTestRetrier(mc, true)

		rd1 := time.Now().Add(5 * time.Second)
		rd2 := time.Now().Add(10 * time.Second)
		if err := r.SetReadDeadline(rd1); err != nil {
			t.Fatalf("SetReadDeadline(rd1): %v", err)
		}
		buf := make([]byte, 8)
		if n, err := r.Read(buf); err != nil || n != 3 {
			t.Fatalf("first Read = (%d, %v), want (3, nil)", n, err)
		}
		// Simulate underlying conn deadline clearing externally; next Read must re-apply r.readDeadline.
		_ = mc.SetReadDeadline(time.Time{})
		if err := r.SetReadDeadline(rd2); err != nil {
			t.Fatalf("SetReadDeadline(rd2): %v", err)
		}
		if n, err := r.Read(buf); err != nil || n != 3 {
			t.Fatalf("second Read = (%d, %v), want (3, nil)", n, err)
		}

		mc.mu.Lock()
		gotR := append([]time.Time(nil), mc.readDeadlines...)
		mc.mu.Unlock()
		// SetReadDeadline(rd1) + Read#1 + clear + SetReadDeadline(rd2) + Read#2 = 5 calls
		if len(gotR) != 5 || !gotR[1].Equal(rd1) || !gotR[4].Equal(rd2) {
			t.Fatalf("unexpected read deadline sequence: %v", gotR)
		}

		wd1 := time.Now().Add(3 * time.Second)
		wd2 := time.Now().Add(7 * time.Second)
		if err := r.SetWriteDeadline(wd1); err != nil {
			t.Fatalf("SetWriteDeadline(wd1): %v", err)
		}
		if _, err := r.Write([]byte("a")); err != nil {
			t.Fatalf("first Write: %v", err)
		}
		if err := r.SetWriteDeadline(wd2); err != nil {
			t.Fatalf("SetWriteDeadline(wd2): %v", err)
		}
		if _, err := r.Write([]byte("b")); err != nil {
			t.Fatalf("second Write: %v", err)
		}

		mc.mu.Lock()
		gotW := append([]time.Time(nil), mc.writeDeadlines...)
		mc.mu.Unlock()
		if len(gotW) != 4 || !gotW[1].Equal(wd1) || !gotW[3].Equal(wd2) {
			t.Fatalf("unexpected write deadline sequence: %v", gotW)
		}
	})

	t.Run("first_read_before_retry_complete_preserves_teedFirstWrite_readWait", func(t *testing.T) {
		mc := &mockRetrierConn{
			readChunks: [][]byte{[]byte("ok")},
		}
		r := newTestRetrier(mc, false)
		r.timeout = 1200 * time.Millisecond

		if _, err := r.Write([]byte("hello")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		mc.mu.Lock()
		countAfterWrite := len(mc.readDeadlines)
		retryWaitDL := mc.readDeadlines[countAfterWrite-1]
		mc.mu.Unlock()
		if retryWaitDL.IsZero() {
			t.Fatalf("expected non-zero retry readWait deadline from teedFirstWrite")
		}

		buf := make([]byte, 8)
		if n, err := r.Read(buf); err != nil || n != 2 {
			t.Fatalf("Read = (%d, %v), want (2, nil)", n, err)
		}
		mc.mu.Lock()
		// Before c.Read, Read must NOT have inserted a zero SetReadDeadline;
		// after c.Read, retry completion restores r.readDeadline (zero).
		beforeReadCount := len(mc.readDeadlines)
		mc.mu.Unlock()
		if beforeReadCount != countAfterWrite+1 {
			t.Fatalf("expected 1 SetReadDeadline after first Read completion, got %d total (was %d)",
				beforeReadCount, countAfterWrite)
		}
	})
}

func TestRetrierWriteToAndReadFromStreamViaRetrier(t *testing.T) {
	mc := &mockRetrierConn{
		readChunks: [][]byte{[]byte("chunk1"), []byte("chunk2")},
	}
	r := newTestRetrier(mc, true)

	rd := time.Now().Add(5 * time.Second)
	wd := time.Now().Add(6 * time.Second)
	_ = r.SetReadDeadline(rd)
	_ = r.SetWriteDeadline(wd)

	mc.mu.Lock()
	mc.readDeadlines = nil
	mc.writeDeadlines = nil
	mc.mu.Unlock()

	var dst bytes.Buffer
	n, err := r.WriteTo(&dst)
	if err != nil || n != 12 || dst.String() != "chunk1chunk2" {
		t.Fatalf("WriteTo = (%d, %v, %q), want (12, nil, chunk1chunk2)", n, err, dst.String())
	}
	mc.mu.Lock()
	rDLs := len(mc.readDeadlines)
	mc.mu.Unlock()
	if rDLs == 0 {
		t.Fatalf("expected WriteTo fallback to stream via retrier.Read and apply read deadlines")
	}

	n, err = r.ReadFrom(bytes.NewBufferString("payload"))
	if err != nil || n != 7 || mc.written.String() != "payload" {
		t.Fatalf("ReadFrom = (%d, %v, %q), want (7, nil, payload)", n, err, mc.written.String())
	}
	mc.mu.Lock()
	wDLs := len(mc.writeDeadlines)
	mc.mu.Unlock()
	if wDLs == 0 {
		t.Fatalf("expected ReadFrom fallback to stream via retrier.Write and apply write deadlines")
	}
}

func TestRetrier267NilAndFailedDialGuards(t *testing.T) {
	t.Run("nil_dialer_and_raddr_guards", func(t *testing.T) {
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}
		if _, err := DialWithSplitRetry(nil, nil, addr); err == nil {
			t.Fatalf("expected error on nil dialer")
		}
		if _, err := DialWithSplitRetry(&protect.RDial{}, nil, nil); err == nil {
			t.Fatalf("expected error on nil raddr")
		}
		if _, err := DialAny([]protect.RDialer{&protect.RDial{}}, nil, nil); err == nil {
			t.Fatalf("expected error on nil raddr in DialAny")
		}
		var typedNilAddr *net.TCPAddr
		if _, err := DialAny([]protect.RDialer{&protect.RDial{}}, nil, typedNilAddr); err == nil {
			t.Fatalf("expected error on typed-nil raddr in DialAny")
		}

		r := newTestRetrier(nil, false)
		r.raddr = typedNilAddr
		if _, err := r.doDialLocked(settings.SplitNever); err == nil {
			t.Fatalf("expected error on typed-nil r.raddr in doDialLocked")
		}
	})

	t.Run("dialLocked_clears_conn_when_dialStratLocked_fails", func(t *testing.T) {
		mc := &mockRetrierConn{}
		r := newTestRetrier(mc, false)
		r.dialerOpts.Retry = settings.RetryNever
		r.retryCount = 1

		r.mu.Lock()
		err := r.dialLocked()
		r.mu.Unlock()
		if err == nil {
			t.Fatalf("expected dialLocked error when retry exhausted")
		}
		if !mc.closed {
			t.Fatalf("expected previous r.conn to be closed")
		}
		if r.conn != nil {
			t.Fatalf("expected r.conn to be cleared to nil after dialStratLocked failure")
		}
	})

	t.Run("dialerID_bounds_and_nil_guards", func(t *testing.T) {
		rEmpty := &retrier{}
		if got := rEmpty.dialerID(); got != "" {
			t.Fatalf("expected empty dialerID for empty dialers, got %q", got)
		}

		rMultiZero := &retrier{multidial: true}
		if got := rMultiZero.dialerID(); got != "" {
			t.Fatalf("expected empty dialerID for empty multidial dialers, got %q", got)
		}

		var nilRDial *protect.RDial
		rTypedNil := &retrier{dialers: []protect.RDialer{nilRDial}}
		if got := rTypedNil.dialerID(); got != "" {
			t.Fatalf("expected empty dialerID for typed-nil dialer, got %q", got)
		}
	})
}
