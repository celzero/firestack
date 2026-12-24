// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultFloodTripThreshold = 16
	defaultFloodWindow        = 8 * time.Second
	defaultFloodGateTTL       = 30 * time.Second
	defaultFloodMaxEntries    = 2048
	unknownFloodUID           = "unknown"
)

// floodAction reports whether a blocked flow attempt should pass through normal
// reporting/teardown or be dropped silently by an active flood gate.
type floodAction uint8

const (
	floodPass floodAction = iota
	floodDrop
)

// floodKey identifies a primary per-(uid, proto, destination) flood bucket.
// All fields are comparable value types so lookups remain stack-allocated.
type floodKey struct {
	uid   string
	proto string
	dst   netip.AddrPort
}

// dstKey tracks active tripped primary entries per (proto, destination) for
// O(1) multi-UID conflict checks during clearAllowed.
type dstKey struct {
	proto string
	dst   netip.AddrPort
}

// floodGateConfig holds timing, threshold, and capacity limits for floodGate.
type floodGateConfig struct {
	// tripThreshold is the number of blocked hits allowed within window before
	// tripping the gate; hit tripThreshold+1 transitions to floodDrop.
	tripThreshold int
	// window bounds the trailing sliding counting interval prior to tripping.
	window time.Duration
	// gateTTL is the rolling inactivity timeout for a tripped primary entry.
	gateTTL time.Duration
	// maxEntries caps the primary LRU map size.
	maxEntries int
	// now returns the current time; defaults to time.Now when nil.
	now func() time.Time
}

// defaultFloodGateConfig returns the approved production defaults for floodGate.
func defaultFloodGateConfig() floodGateConfig {
	return floodGateConfig{
		tripThreshold: defaultFloodTripThreshold,
		window:        defaultFloodWindow,
		gateTTL:       defaultFloodGateTTL,
		maxEntries:    defaultFloodMaxEntries,
		now:           time.Now,
	}
}

func normalizeFloodGateConfig(cfg floodGateConfig) floodGateConfig {
	def := defaultFloodGateConfig()
	if cfg.tripThreshold <= 0 {
		cfg.tripThreshold = def.tripThreshold
	}
	if cfg.window <= 0 {
		cfg.window = def.window
	}
	if cfg.gateTTL <= 0 {
		cfg.gateTTL = def.gateTTL
	}
	if cfg.maxEntries <= 0 {
		cfg.maxEntries = def.maxEntries
	}
	if cfg.now == nil {
		cfg.now = def.now
	}
	return cfg
}

// floodEntry is a node in the primary intrusive doubly-linked LRU list.
// Head is the most-recently-used entry; tail is the least-recently-used entry.
type floodEntry struct {
	key  floodKey
	prev *floodEntry
	next *floodEntry

	firstBlocked time.Time
	lastBlocked  time.Time

	hitTimes []time.Time
	hitHead  int
	hitCount int
	hits     int

	tripped bool
	removed bool
}

// floodGate tracks repeatedly blocked flows in a bounded LRU table without
// spawning any background goroutines. Once tripped, hot-path drops perform zero
// heap allocations.
type floodGate struct {
	mu     sync.Mutex
	active atomic.Int32
	cfg    floodGateConfig

	entries      map[floodKey]*floodEntry
	entryHead    *floodEntry
	entryTail    *floodEntry
	trippedByDst map[dstKey]int
}

// newFloodGate constructs a bounded floodGate using cfg, filling unset fields
// with defaultFloodGateConfig values.
func newFloodGate(cfg floodGateConfig) *floodGate {
	c := normalizeFloodGateConfig(cfg)
	return &floodGate{
		cfg:          c,
		entries:      make(map[floodKey]*floodEntry),
		trippedByDst: make(map[dstKey]int),
	}
}

func (g *floodGate) now() time.Time {
	if g == nil || g.cfg.now == nil {
		return time.Now()
	}
	return g.cfg.now()
}

// recordBlock records a blocked flow decision for (uid, proto, dst). Hits 1
// through tripThreshold within window return floodPass. Hit tripThreshold+1
// trips the gate and returns floodDrop.
func (g *floodGate) recordBlock(
	uid, proto string,
	dst netip.AddrPort,
) floodAction {
	if g == nil {
		return floodPass
	}
	if uid == "" {
		uid = unknownFloodUID
	}
	dst = unmapAddrPort(dst)
	fk := floodKey{uid: uid, proto: proto, dst: dst}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	e, ok := g.entries[fk]
	if !ok {
		e = &floodEntry{
			key:          fk,
			firstBlocked: now,
			lastBlocked:  now,
			hitTimes:     make([]time.Time, g.cfg.tripThreshold),
			hitHead:      0,
			hitCount:     1,
			hits:         1,
		}
		e.hitTimes[0] = now
		g.entries[fk] = e
		g.pushEntryFront(e)
		if len(g.entries) > g.cfg.maxEntries {
			g.evictEntryLRU()
		}
		return floodPass
	}

	g.moveEntryFront(e)

	if e.tripped {
		// Rolling gateTTL expired: restart as hit #1.
		if now.Sub(e.lastBlocked) > g.cfg.gateTTL {
			g.unmarkTrippedLocked(e)
			e.firstBlocked = now
			e.lastBlocked = now
			e.resetHitsLocked(now, g.cfg.tripThreshold)
			return floodPass
		}

		// Still tripped: roll TTL and drop.
		e.lastBlocked = now
		return floodDrop
	}

	// Untripped entry: evict timestamps outside the trailing sliding window.
	e.pruneHitsLocked(now, g.cfg.window)
	e.lastBlocked = now

	if e.hitCount >= g.cfg.tripThreshold {
		// This hit is tripThreshold+1 inside the trailing window: trip the gate.
		e.hits = e.hitCount + 1
		e.hitHead = 0
		e.hitCount = 0
		g.markTrippedLocked(e)
		e.firstBlocked = now
		return floodDrop
	}

	e.appendHitLocked(now, g.cfg.tripThreshold)
	return floodPass
}

// clearAllowed removes any primary entry once a flow is explicitly allowed,
// ensuring immediate recovery without waiting for TTL expiry.
func (g *floodGate) clearAllowed(uid, proto string, dst netip.AddrPort) {
	if g == nil {
		return
	}
	if uid == "" {
		uid = unknownFloodUID
	}
	dst = unmapAddrPort(dst)
	fk := floodKey{uid: uid, proto: proto, dst: dst}

	g.mu.Lock()
	defer g.mu.Unlock()

	if e, hasPrimary := g.entries[fk]; hasPrimary {
		g.removeEntry(e)
	}
}

// reset clears the primary LRU table and resets active to 0.
func (g *floodGate) reset() {
	if g == nil {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	for e := g.entryHead; e != nil; e = e.next {
		e.removed = true
		e.tripped = false
	}

	g.entries = make(map[floodKey]*floodEntry)
	g.entryHead = nil
	g.entryTail = nil
	g.trippedByDst = make(map[dstKey]int)

	g.active.Store(0)
}

// stats returns the current primary table entry count.
func (g *floodGate) stats() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
}

func (g *floodGate) markTrippedLocked(e *floodEntry) {
	if e.tripped {
		return
	}
	e.tripped = true
	g.active.Add(1)
	g.trippedByDst[dstKey{proto: e.key.proto, dst: e.key.dst}]++
}

func (g *floodGate) unmarkTrippedLocked(e *floodEntry) {
	if !e.tripped {
		return
	}
	e.tripped = false
	g.active.Add(-1)
	dk := dstKey{proto: e.key.proto, dst: e.key.dst}
	if n := g.trippedByDst[dk] - 1; n <= 0 {
		delete(g.trippedByDst, dk)
	} else {
		g.trippedByDst[dk] = n
	}
}

func (e *floodEntry) ensureHitRing(capSize int) {
	if cap(e.hitTimes) < capSize {
		e.hitTimes = make([]time.Time, capSize)
	} else if len(e.hitTimes) < capSize {
		e.hitTimes = e.hitTimes[:capSize]
	}
}

func (e *floodEntry) resetHitsLocked(now time.Time, capSize int) {
	e.ensureHitRing(capSize)
	e.hitTimes[0] = now
	e.hitHead = 0
	e.hitCount = 1
	e.hits = 1
	e.firstBlocked = now
}

func (e *floodEntry) pruneHitsLocked(now time.Time, window time.Duration) {
	n := len(e.hitTimes)
	if n == 0 {
		e.hitHead = 0
		e.hitCount = 0
		e.hits = 0
		return
	}
	for e.hitCount > 0 && now.Sub(e.hitTimes[e.hitHead]) > window {
		e.hitHead++
		if e.hitHead == n {
			e.hitHead = 0
		}
		e.hitCount--
	}
	e.hits = e.hitCount
	if e.hitCount > 0 {
		e.firstBlocked = e.hitTimes[e.hitHead]
	}
}

func (e *floodEntry) appendHitLocked(now time.Time, capSize int) {
	e.ensureHitRing(capSize)
	n := len(e.hitTimes)
	idx := (e.hitHead + e.hitCount) % n
	e.hitTimes[idx] = now
	if e.hitCount == 0 {
		e.firstBlocked = now
	}
	e.hitCount++
	e.hits = e.hitCount
}

func (g *floodGate) pushEntryFront(e *floodEntry) {
	e.prev = nil
	e.next = g.entryHead
	if g.entryHead != nil {
		g.entryHead.prev = e
	} else {
		g.entryTail = e
	}
	g.entryHead = e
}

func (g *floodGate) moveEntryFront(e *floodEntry) {
	if g.entryHead == e {
		return
	}
	g.unlinkEntry(e)
	g.pushEntryFront(e)
}

func (g *floodGate) unlinkEntry(e *floodEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else if g.entryHead == e {
		g.entryHead = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if g.entryTail == e {
		g.entryTail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (g *floodGate) removeEntry(e *floodEntry) {
	if e.removed {
		return
	}
	delete(g.entries, e.key)
	g.unlinkEntry(e)
	e.removed = true
	g.unmarkTrippedLocked(e)
}

func (g *floodGate) evictEntryLRU() {
	tail := g.entryTail
	if tail == nil {
		return
	}
	g.removeEntry(tail)
}

// unmapAddrPort strips IPv4-in-IPv6 mapping so dual-stack representations share
// identical map keys.
func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	addr := ap.Addr()
	if addr.Is4In6() {
		return netip.AddrPortFrom(addr.Unmap(), ap.Port())
	}
	return ap
}
