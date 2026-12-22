// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/settings"
)

type deadlineStreamMockConn struct {
	net.Conn
	mu             sync.Mutex
	readBuf        *bytes.Buffer
	written        bytes.Buffer
	readCalls      int
	writeCalls     int
	readFromCalls  int
	writeToCalls   int
	setBothCount   int
	setReadCount   int
	setWriteCount  int
	lastReadDL     time.Time
	lastWriteDL    time.Time
	setZeroCount   int
	readErr        error
	closeWriteCnt  int
	closeReadCnt   int
	abortCnt       int
	skipCloseWrite bool
}

func (c *deadlineStreamMockConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	c.readCalls++
	rerr := c.readErr
	rb := c.readBuf
	c.mu.Unlock()
	if rb != nil && rb.Len() > 0 {
		return rb.Read(b)
	}
	if rerr != nil {
		return 0, rerr
	}
	return 0, io.EOF
}

func (c *deadlineStreamMockConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeCalls++
	return c.written.Write(b)
}

func (c *deadlineStreamMockConn) ReadFrom(r io.Reader) (int64, error) {
	c.mu.Lock()
	c.readFromCalls++
	c.mu.Unlock()
	return io.Copy(&c.written, r)
}

func (c *deadlineStreamMockConn) WriteTo(w io.Writer) (int64, error) {
	c.mu.Lock()
	c.writeToCalls++
	rb := c.readBuf
	rerr := c.readErr
	c.mu.Unlock()
	var n int64
	if rb != nil {
		var err error
		n, err = io.Copy(w, rb)
		if err != nil {
			return n, err
		}
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return n, rerr
	}
	return n, nil
}

func (c *deadlineStreamMockConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setBothCount++
	if t.IsZero() {
		c.setZeroCount++
	}
	c.lastReadDL = t
	c.lastWriteDL = t
	return nil
}

func (c *deadlineStreamMockConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setReadCount++
	if t.IsZero() {
		c.setZeroCount++
	}
	c.lastReadDL = t
	return nil
}

func (c *deadlineStreamMockConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setWriteCount++
	if t.IsZero() {
		c.setZeroCount++
	}
	c.lastWriteDL = t
	return nil
}

func (c *deadlineStreamMockConn) Close() error { return nil }

func (c *deadlineStreamMockConn) CloseRead() error {
	c.mu.Lock()
	c.closeReadCnt++
	c.mu.Unlock()
	return nil
}

func (c *deadlineStreamMockConn) CloseWrite() error {
	c.mu.Lock()
	c.closeWriteCnt++
	c.mu.Unlock()
	return nil
}

func (c *deadlineStreamMockConn) Abort() {
	c.mu.Lock()
	c.abortCnt++
	c.mu.Unlock()
}

func (c *deadlineStreamMockConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1111}
}

func (c *deadlineStreamMockConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
}

func TestRwextReadFromWriteToDeadlines(t *testing.T) {
	origOpts := settings.GetDialerOpts()
	t.Cleanup(func() {
		settings.SetDialerOpts(origOpts.Strat, origOpts.Retry, origOpts.ReadBufferSize, origOpts.ReadTimeoutSec, origOpts.LowerKeepAlive)
	})

	t.Run("zero_deadlines_delegates_to_fastpath", func(t *testing.T) {
		settings.SetDialerOpts(origOpts.Strat, origOpts.Retry, 0, 0, origOpts.LowerKeepAlive)

		c := &deadlineStreamMockConn{readBuf: bytes.NewBufferString("hello")}
		rw := rwext{Conn: c, minidle: 0}

		if _, err := rw.ReadFrom(bytes.NewBufferString("upload")); err != nil {
			t.Fatalf("ReadFrom failed: %v", err)
		}
		var dst bytes.Buffer
		if _, err := rw.WriteTo(&dst); err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
		if dst.String() != "hello" {
			t.Fatalf("WriteTo got %q, want %q", dst.String(), "hello")
		}
		if c.readFromCalls != 1 || c.writeToCalls != 1 {
			t.Fatalf("expected direct ReadFrom/WriteTo delegation (1,1), got (%d,%d)", c.readFromCalls, c.writeToCalls)
		}
		if c.setZeroCount == 0 {
			t.Fatalf("expected extendForever to clear deadlines when r=0 && w=0")
		}
	})

	t.Run("active_deadlines_stream_via_rwext", func(t *testing.T) {
		settings.SetDialerOpts(origOpts.Strat, origOpts.Retry, 5, 5, origOpts.LowerKeepAlive)

		c := &deadlineStreamMockConn{readBuf: bytes.NewBufferString("hello")}
		rw := rwext{Conn: c, minidle: 0}

		if _, err := rw.ReadFrom(bytes.NewBufferString("upload")); err != nil {
			t.Fatalf("ReadFrom failed: %v", err)
		}
		var dst bytes.Buffer
		if _, err := rw.WriteTo(&dst); err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
		if dst.String() != "hello" {
			t.Fatalf("WriteTo got %q, want %q", dst.String(), "hello")
		}
		if c.readFromCalls != 0 || c.writeToCalls != 0 {
			t.Fatalf("must not bypass rwext when deadlines active: readFrom=%d writeTo=%d", c.readFromCalls, c.writeToCalls)
		}
		if c.writeCalls == 0 || c.setWriteCount == 0 || c.lastWriteDL.IsZero() {
			t.Fatalf("expected rwext.Write to extend write deadline (writes=%d, setW=%d, dl=%v)", c.writeCalls, c.setWriteCount, c.lastWriteDL)
		}
		if c.readCalls == 0 || c.setReadCount == 0 || c.lastReadDL.IsZero() {
			t.Fatalf("expected rwext.Read to extend read deadline (reads=%d, setR=%d, dl=%v)", c.readCalls, c.setReadCount, c.lastReadDL)
		}
	})
}

type tcpCountingConn struct {
	*net.TCPConn
	readDLCount  atomic.Int32
	writeDLCount atomic.Int32
}

func (c *tcpCountingConn) SetReadDeadline(t time.Time) error {
	c.readDLCount.Add(1)
	return c.TCPConn.SetReadDeadline(t)
}

func (c *tcpCountingConn) SetWriteDeadline(t time.Time) error {
	c.writeDLCount.Add(1)
	return c.TCPConn.SetWriteDeadline(t)
}

func (c *tcpCountingConn) SyscallConn() (syscall.RawConn, error) {
	return c.TCPConn.SyscallConn()
}

func TestForwardPreservesRwextWhenTimeoutPositive(t *testing.T) {
	origOpts := settings.GetDialerOpts()
	t.Cleanup(func() {
		settings.SetDialerOpts(origOpts.Strat, origOpts.Retry, origOpts.ReadBufferSize, origOpts.ReadTimeoutSec, origOpts.LowerKeepAlive)
	})
	settings.SetDialerOpts(origOpts.Strat, origOpts.Retry, 5, 5, origOpts.LowerKeepAlive)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan *net.TCPConn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn.(*net.TCPConn)
		}
	}()

	rawRemote, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	remoteTCP := rawRemote.(*net.TCPConn)
	t.Cleanup(func() { _ = remoteTCP.Close() })

	serverTCP := <-accepted
	t.Cleanup(func() { _ = serverTCP.Close() })

	counted := &tcpCountingConn{TCPConn: remoteTCP}
	rw := rwext{Conn: counted, minidle: 0}

	localA, localB := net.Pipe()
	t.Cleanup(func() {
		_ = localA.Close()
		_ = localB.Close()
	})

	go func() {
		buf := make([]byte, 16)
		_, _ = serverTCP.Read(buf)
		_, _ = serverTCP.Write([]byte("pong"))
		_ = serverTCP.CloseWrite()
	}()
	go func() {
		_, _ = localB.Write([]byte("ping"))
		buf := make([]byte, 16)
		_, _ = localB.Read(buf)
		_ = localB.Close()
	}()

	h := newTestBaseHandler(t, &fakeFlowListener{}, false)
	smm := tcpSummary("c-rwext-fwd", "10123", netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("127.0.0.1"))
	smm.PID = ipn.Exit
	h.forward(localA, rw, smm)

	if counted.readDLCount.Load() == 0 || counted.writeDLCount.Load() == 0 {
		t.Fatalf("expected rwext to remain wrapped and extend deadlines (readDL=%d, writeDL=%d)",
			counted.readDLCount.Load(), counted.writeDLCount.Load())
	}
}

func TestResetOrCloseAndDownload(t *testing.T) {
	t.Run("normal_and_expected_errors_close_gracefully", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
		}{
			{name: "nil", err: nil},
			{name: "io_eof", err: io.EOF},
			{name: "wrapped_io_eof", err: fmt.Errorf("read: %w", io.EOF)},
			{name: "net_err_closed", err: net.ErrClosed},
			{name: "wrapped_net_err_closed", err: fmt.Errorf("op: %w", net.ErrClosed)},
			{name: "context_canceled", err: context.Canceled},
			{name: "wrapped_context_canceled", err: fmt.Errorf("ctx: %w", context.Canceled)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := &deadlineStreamMockConn{}
				resetOrClose(c, core.CopW, tc.err)
				if c.abortCnt != 0 {
					t.Fatalf("expected no Abort() for %v, got %d", tc.err, c.abortCnt)
				}
				if c.closeWriteCnt != 1 {
					t.Fatalf("expected CloseWrite() once for %v, got %d", tc.err, c.closeWriteCnt)
				}
			})
		}
	})

	t.Run("abnormal_error_aborts_local", func(t *testing.T) {
		c := &deadlineStreamMockConn{}
		resetOrClose(c, core.CopW, errors.New("i/o timeout"))
		if c.abortCnt != 1 {
			t.Fatalf("expected Abort() once, got %d", c.abortCnt)
		}
		if c.closeWriteCnt != 0 {
			t.Fatalf("expected no graceful CloseWrite() on abort, got %d", c.closeWriteCnt)
		}
	})

	t.Run("typed_nil_aborter_does_not_panic", func(t *testing.T) {
		var nilAborter *deadlineStreamMockConn
		resetOrClose(nilAborter, core.CopW, errors.New("boom"))
	})

	t.Run("download_aborts_on_abnormal_error_only", func(t *testing.T) {
		localErr := &deadlineStreamMockConn{}
		remoteErr := &deadlineStreamMockConn{readErr: errors.New("connection reset by peer")}
		_, err := download("test-rst", localErr, remoteErr)
		if err == nil {
			t.Fatalf("expected download error")
		}
		if localErr.abortCnt != 1 {
			t.Fatalf("expected local.Abort() on abnormal download error, got %d", localErr.abortCnt)
		}

		localEOF := &deadlineStreamMockConn{}
		remoteEOF := &deadlineStreamMockConn{readErr: io.EOF}
		_, err = download("test-eof", localEOF, remoteEOF)
		if err != nil {
			t.Fatalf("expected nil err on EOF, got %v", err)
		}
		if localEOF.abortCnt != 0 || localEOF.closeWriteCnt != 1 {
			t.Fatalf("expected graceful CloseWrite on EOF, got abort=%d closeWrite=%d",
				localEOF.abortCnt, localEOF.closeWriteCnt)
		}
	})
}
