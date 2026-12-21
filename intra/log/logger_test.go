// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package log

import (
	"bytes"
	"io"
	golog "log"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

var sinkPC uintptr
var sinkFile string

func BenchmarkSpamID(b *testing.B) {
	msg32 := "calleratabcdefghijk1234567890024callerat" // >12 chars; only first 12 used
	raw := unsafe.StringData(msg32)

	b.Run("fhash12", func(b *testing.B) {
		var h uint64
		for b.Loop() {
			h = fhash(unsafe.Slice(raw, 12))
		}
		sinkPC = uintptr(h)
	})

	b.Run("Caller", func(b *testing.B) {
		for b.Loop() {
			pc, file, _, _ := runtime.Caller(callerat)
			sinkPC = pc
			sinkFile = file
		}
	})

	b.Run("Callers", func(b *testing.B) {
		for b.Loop() {
			pcs := make([]uintptr, maxCallerDepth)
			n := runtime.Callers(callerat, pcs)
			sinkPC = pcs[0]
			_ = n
		}
	})
}

// benchmsg returns a pseudo-random string of length in [1, 2048].
func benchmsg(rng *rand.Rand) string {
	n := 1 + rng.IntN(2048)
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + rng.IntN(26))
	}
	return unsafe.String(&b[0], n)
}

func BenchmarkLogCall(b *testing.B) {
	// log levels to benchmark, mapped to their logger methods
	type levelTest struct {
		name string
		call func(l *simpleLogger, at int, msg string)
	}
	levels := []levelTest{
		{"VV", func(l *simpleLogger, at int, msg string) { l.VeryVerbosef(nokey, at, msg) }},
		{"V", func(l *simpleLogger, at int, msg string) { l.Verbosef(nokey, at, msg) }},
		{"D", func(l *simpleLogger, at int, msg string) { l.Debugf(nokey, at, msg) }},
		{"I", func(l *simpleLogger, at int, msg string) { l.Infof(nokey, at, msg) }},
		{"W", func(l *simpleLogger, at int, msg string) { l.Warnf(nokey, at, msg) }},
		{"E", func(l *simpleLogger, at int, msg string) { l.Errorf(nokey, at, msg) }},
	}

	// callerdepth values to benchmark
	depths := []uint8{0, 5, 9}

	oncemsg := benchmsg(rand.New(rand.NewChaCha8([32]byte{42})))

	for _, depth := range depths {
		for _, lt := range levels {
			name := lt.name + "/depth" + string(rune('0'+depth))
			b.Run(name, func(b *testing.B) {
				l := NewLogger("bench")
				l.SetLevel(VVERBOSE)
				l.SetCallerDepth(depth)
				// suppress stdout/stderr I/O so benchmark measures CPU, not write(2)
				l.o = golog.New(io.Discard, "", 0)
				l.e = golog.New(io.Discard, "", 0)

				// rng := rand.New(rand.NewChaCha8([32]byte{42}))

				for b.Loop() {
					lt.call(l, callerat, oncemsg)
				}
			})
		}
	}
}

func TestSpammySummaryFormatNoInjection(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("out() writes to logcat on Android; capture is host-only")
	}
	l := NewLogger("spamtest")
	l.SetLevel(WARN)
	l.SetConsoleLevel(NONE)
	l.SetCallerDepth(0)

	var buf bytes.Buffer
	l.o = golog.New(&buf, "", 0)
	l.e = golog.New(&buf, "", 0)

	// Force the spammy summary branch on the next WARN log call.
	l.skips[WARN].Store(spammsgThreshold[WARN] + 1)

	const tricky = "com: %s: for"
	l.emitlog(WARN, nokey, callerat, tricky)

	got := buf.String()
	if !strings.Contains(got, "spammy..."+tricky+" ") {
		t.Fatalf("expected literal %q in spammy summary, got %q", tricky, got)
	}
	if strings.Contains(got, "%!s(") || strings.Contains(got, "%!(MISSING)") {
		t.Fatalf("format-string injection detected in spammy summary: %q", got)
	}
}
