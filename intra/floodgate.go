// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultFloodTripThreshold   = 16
	defaultFloodWindow          = 8 * time.Second
	defaultFloodGateTTL         = 30 * time.Second
	defaultFloodIngressTTL      = 5 * time.Second
	defaultFloodSummaryInterval = 15 * time.Second
	defaultFloodMaxEntries      = 2048
	defaultFloodMaxIngress      = 4096
	unknownFloodUID             = "unknown"
	unknownFloodSentinelUID     = "-1"
)

func isUnknownFloodUID(uid string) bool {
	return uid == "" || uid == unknownFloodUID || uid == unknownFloodSentinelUID
}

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

// ingressKey identifies a port-agnostic fast-path entry checked before full
// flow attribution. All fields are comparable value types so lookups avoid
// allocations, and dropping the ephemeral source port catches reconnect bursts.
type ingressKey struct {
	proto   string
	srcAddr netip.Addr
	dst     netip.AddrPort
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
	// ingressTTL is the fixed, non-rolling lifetime of an ingress fast-path entry
	// so policy changes (such as unblocking an app) re-validate within ingressTTL.
	ingressTTL time.Duration
	// summaryInterval controls how often coalesced drop summaries are emitted.
	summaryInterval time.Duration
	// maxEntries caps the primary LRU map size.
	maxEntries int
	// maxIngress caps the ingress fast-path LRU map size.
	maxIngress int
	// now returns the current time; defaults to time.Now when nil.
	now func() time.Time
}

// defaultFloodGateConfig returns the approved production defaults for floodGate.
func defaultFloodGateConfig() floodGateConfig {
	return floodGateConfig{
		tripThreshold:   defaultFloodTripThreshold,
		window:          defaultFloodWindow,
		gateTTL:         defaultFloodGateTTL,
		ingressTTL:      defaultFloodIngressTTL,
		summaryInterval: defaultFloodSummaryInterval,
		maxEntries:      defaultFloodMaxEntries,
		maxIngress:      defaultFloodMaxIngress,
		now:             time.Now,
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
	if cfg.ingressTTL <= 0 {
		cfg.ingressTTL = def.ingressTTL
	}
	if cfg.summaryInterval <= 0 {
		cfg.summaryInterval = def.summaryInterval
	}
	if cfg.maxEntries <= 0 {
		cfg.maxEntries = def.maxEntries
	}
	if cfg.maxIngress <= 0 {
		cfg.maxIngress = def.maxIngress
	}
	if cfg.now == nil {
		cfg.now = def.now
	}
	return cfg
}

// coalescedSummary aggregates suppressed blocked-flow events for a tripped gate.
type coalescedSummary struct {
	ID           string
	Proto        string
	UID          string
	Source       string
	Target       string
	Suppressed   uint64
	FirstBlocked time.Time
	LastBlocked  time.Time
	Err          error
}

// formatCoalescedMsg renders a concise human-readable message describing a
// coalesced flood summary.
func formatCoalescedMsg(err error, suppressed uint64) string {
	var base string
	if err != nil {
		base = err.Error()
	}
	if base == "" {
		base = "blocked"
	}
	if suppressed == 0 {
		return base
	}
	return base + " (suppressed " + strconv.FormatUint(suppressed, 10) + " repeats)"
}

// floodEntry is a node in the primary intrusive doubly-linked LRU list.
// Head is the most-recently-used entry; tail is the least-recently-used entry.
type floodEntry struct {
	key  floodKey
	prev *floodEntry
	next *floodEntry

	firstBlocked time.Time
	lastBlocked  time.Time
	lastSummary  time.Time

	hitTimes   []time.Time
	hitHead    int
	hitCount   int
	hits       int
	suppressed uint64
	generation uint64

	lastCID string
	lastSrc netip.AddrPort
	lastErr error

	tripped bool
	removed bool
}

// ingressEntry is a node in the ingress fast-path intrusive doubly-linked LRU list.
// It holds a direct pointer and generation stamp referencing its owning floodEntry
// so evicted, cleared, or re-windowed primary entries are rejected in O(1).
type ingressEntry struct {
	key       ingressKey
	prev      *ingressEntry
	next      *ingressEntry
	owner     *floodEntry
	ownerUID  string
	ownerGen  uint64
	expiresAt time.Time
}

// floodGate tracks repeatedly blocked flows in bounded LRU tables without
// spawning any background goroutines. Once tripped, hot-path drops perform zero
// heap allocations until a periodic coalescedSummary is due.
type floodGate struct {
	mu     sync.Mutex
	active atomic.Int32
	cfg    floodGateConfig

	entries      map[floodKey]*floodEntry
	entryHead    *floodEntry
	entryTail    *floodEntry
	trippedByDst map[dstKey]int

	ingress     map[ingressKey]*ingressEntry
	ingressHead *ingressEntry
	ingressTail *ingressEntry

	contested            map[ingressKey]int64
	ingressDisabledUntil int64 // UnixNano; disables ingress caching after contested eviction
}

// newFloodGate constructs a bounded floodGate using cfg, filling unset fields
// with defaultFloodGateConfig values.
func newFloodGate(cfg floodGateConfig) *floodGate {
	c := normalizeFloodGateConfig(cfg)
	return &floodGate{
		cfg:          c,
		entries:      make(map[floodKey]*floodEntry),
		trippedByDst: make(map[dstKey]int),
		ingress:      make(map[ingressKey]*ingressEntry),
		contested:    make(map[ingressKey]int64),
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
// trips the gate and returns floodDrop. A non-nil *coalescedSummary is only
// allocated when summaryInterval elapses or a tripped entry with pending drops
// expires or is evicted.
func (g *floodGate) recordBlock(
	uid, proto string,
	src, dst netip.AddrPort,
	cid string,
	err error,
) (floodAction, *coalescedSummary) {
	if g == nil {
		return floodPass, nil
	}
	if uid == "" {
		uid = unknownFloodUID
	}
	src = unmapAddrPort(src)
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
			lastCID:      cid,
			lastSrc:      src,
			lastErr:      err,
		}
		e.hitTimes[0] = now
		g.entries[fk] = e
		g.pushEntryFront(e)
		var flushed *coalescedSummary
		if len(g.entries) > g.cfg.maxEntries {
			flushed = g.evictEntryLRU()
		}
		return floodPass, flushed
	}

	g.moveEntryFront(e)

	if e.tripped {
		// Rolling gateTTL expired: flush any pending summary and restart as hit #1.
		if now.Sub(e.lastBlocked) > g.cfg.gateTTL {
			flushed := g.buildAndClearSummary(e, now)
			g.unmarkTrippedLocked(e)
			e.generation++
			e.firstBlocked = now
			e.lastBlocked = now
			e.lastSummary = time.Time{}
			e.resetHitsLocked(now, g.cfg.tripThreshold)
			e.suppressed = 0
			e.lastCID = cid
			e.lastSrc = src
			e.lastErr = err
			return floodPass, flushed
		}

		// Still tripped: roll TTL, increment drop counter, and refresh ingress entry
		// without extending an unexpired entry's fixed expiresAt.
		if e.suppressed == 0 {
			e.firstBlocked = now
		}
		e.lastBlocked = now
		e.suppressed++
		e.lastCID = cid
		e.lastSrc = src
		e.lastErr = err
		g.upsertIngressLocked(proto, src, dst, e, now)

		if now.Sub(e.lastSummary) >= g.cfg.summaryInterval && e.suppressed > 0 {
			return floodDrop, g.buildAndClearSummary(e, now)
		}
		return floodDrop, nil
	}

	// Untripped entry: evict timestamps outside the trailing sliding window.
	e.pruneHitsLocked(now, g.cfg.window)
	e.lastBlocked = now
	e.lastCID = cid
	e.lastSrc = src
	e.lastErr = err

	if e.hitCount >= g.cfg.tripThreshold {
		// This hit is tripThreshold+1 inside the trailing window: trip the gate.
		e.hits = e.hitCount + 1
		e.hitHead = 0
		e.hitCount = 0
		g.markTrippedLocked(e)
		e.firstBlocked = now
		e.lastSummary = now
		e.suppressed = 1
		g.upsertIngressLocked(proto, src, dst, e, now)
		return floodDrop, nil
	}

	e.appendHitLocked(now, g.cfg.tripThreshold)
	return floodPass, nil
}

// checkIngress tests whether an incoming socket tuple matches an active,
// unexpired fast-path ingress entry. When no primary entries are tripped it
// returns immediately without taking the mutex.
func (g *floodGate) checkIngress(proto string, src, dst netip.AddrPort) (bool, *coalescedSummary) {
	return g.checkIngressLocked(proto, src, dst, "", false)
}

// peekIngress reports whether an active, unexpired fast-path ingress entry
// exists for (proto, srcAddr, dst) and returns its owning UID without mutating
// counters or TTLs. Callers must confirm ownership before dropping.
func (g *floodGate) peekIngress(proto string, src, dst netip.AddrPort) (string, bool) {
	if g == nil || g.active.Load() <= 0 {
		return "", false
	}
	src = unmapAddrPort(src)
	dst = unmapAddrPort(dst)
	now := g.now()
	ik := ingressKey{proto: proto, srcAddr: src.Addr(), dst: dst}

	g.mu.Lock()
	defer g.mu.Unlock()

	ie, ok := g.ingress[ik]
	if !ok {
		return "", false
	}
	owner := ie.owner
	if owner == nil || owner.removed || !owner.tripped || owner.generation != ie.ownerGen {
		g.removeIngress(ie)
		return "", false
	}
	if now.Sub(owner.lastBlocked) > g.cfg.gateTTL || !now.Before(ie.expiresAt) {
		return "", false
	}
	return ie.ownerUID, true
}

// checkIngressForUID matches and accounts an active ingress entry only if its
// owning UID equals uid, preventing one UID's cached deny from dropping another
// UID sharing the same (proto, srcAddr, dst).
func (g *floodGate) checkIngressForUID(uid, proto string, src, dst netip.AddrPort) (bool, *coalescedSummary) {
	if uid == "" {
		uid = unknownFloodUID
	}
	return g.checkIngressLocked(proto, src, dst, uid, true)
}

func (g *floodGate) checkIngressLocked(
	proto string,
	src, dst netip.AddrPort,
	uid string,
	matchUID bool,
) (bool, *coalescedSummary) {
	if g == nil || g.active.Load() <= 0 {
		return false, nil
	}
	src = unmapAddrPort(src)
	dst = unmapAddrPort(dst)
	ik := ingressKey{proto: proto, srcAddr: src.Addr(), dst: dst}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	if g.isIngressDisabledLocked(now.UnixNano()) {
		return false, nil
	}

	ie, ok := g.ingress[ik]
	if !ok {
		return false, nil
	}

	owner := ie.owner
	if owner == nil || owner.removed || !owner.tripped || owner.generation != ie.ownerGen {
		g.removeIngress(ie)
		return false, nil
	}

	if matchUID && ie.ownerUID != uid {
		return false, nil
	}

	if now.Sub(owner.lastBlocked) > g.cfg.gateTTL {
		g.removeIngress(ie)
		flushed := g.buildAndClearSummary(owner, now)
		g.unmarkTrippedLocked(owner)
		owner.generation++
		owner.hitHead = 0
		owner.hitCount = 0
		owner.hits = 0
		owner.lastBlocked = now
		owner.lastSummary = time.Time{}
		return false, flushed
	}

	// Fixed, non-rolling expiry forces periodic re-validation via onFlow().
	if !now.Before(ie.expiresAt) {
		g.removeIngress(ie)
		return false, nil
	}

	g.moveIngressFront(ie)
	g.moveEntryFront(owner)

	if owner.suppressed == 0 {
		owner.firstBlocked = now
	}
	owner.lastBlocked = now
	owner.suppressed++

	if now.Sub(owner.lastSummary) >= g.cfg.summaryInterval && owner.suppressed > 0 {
		return true, g.buildAndClearSummary(owner, now)
	}
	return true, nil
}

// clearAllowed removes any primary and matching ingress entries once a flow is
// explicitly allowed, ensuring immediate recovery without waiting for TTL expiry.
// It returns any pending coalescedSummary for a cleared tripped entry so callers
// do not lose suppressed counts.
func (g *floodGate) clearAllowed(uid, proto string, src, dst netip.AddrPort) *coalescedSummary {
	if g == nil {
		return nil
	}
	if uid == "" {
		uid = unknownFloodUID
	}
	src = unmapAddrPort(src)
	dst = unmapAddrPort(dst)
	fk := floodKey{uid: uid, proto: proto, dst: dst}
	ik := ingressKey{proto: proto, srcAddr: src.Addr(), dst: dst}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	if ie, ok := g.ingress[ik]; ok {
		g.removeIngress(ie)
	}
	// Always mark the port-agnostic ingress tuple contested on any allowed flow
	// so both trip->allow and allow->trip cross-UID orderings avoid collateral drops.
	if ik.srcAddr.IsValid() && ik.dst.IsValid() {
		g.markContestedLocked(ik, now)
	}

	var flushed *coalescedSummary
	if e, hasPrimary := g.entries[fk]; hasPrimary {
		if e.tripped && e.suppressed > 0 {
			flushed = g.buildAndClearSummary(e, now)
		}
		g.removeEntry(e)
	}
	return flushed
}

// flush emits coalesced summaries for all tripped entries with pending
// suppressed counts and resets their pending counters.
func (g *floodGate) flush() []coalescedSummary {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	var out []coalescedSummary
	for e := g.entryHead; e != nil; e = e.next {
		if e.tripped && e.suppressed > 0 {
			out = append(out, g.snapshotAndClearSummary(e, now))
		}
	}
	return out
}

// reset flushes pending summaries, clears both LRU tables, and resets active to 0.
func (g *floodGate) reset() []coalescedSummary {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()

	var out []coalescedSummary
	for e := g.entryHead; e != nil; e = e.next {
		if e.tripped && e.suppressed > 0 {
			out = append(out, g.snapshotAndClearSummary(e, now))
		}
		e.removed = true
		e.tripped = false
	}

	g.entries = make(map[floodKey]*floodEntry)
	g.entryHead = nil
	g.entryTail = nil
	g.trippedByDst = make(map[dstKey]int)

	g.ingress = make(map[ingressKey]*ingressEntry)
	g.ingressHead = nil
	g.ingressTail = nil

	g.contested = make(map[ingressKey]int64)
	g.ingressDisabledUntil = 0

	g.active.Store(0)
	return out
}

// stats returns the current primary and ingress table entry counts.
func (g *floodGate) stats() (entries, ingress int) {
	if g == nil {
		return 0, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries), len(g.ingress)
}

// upsertIngressLocked installs or updates the port-agnostic ingress fast-path
// entry for (proto, srcAddr, dst). An unexpired entry owned by the same active
// generation keeps its original fixed expiresAt so continuous traffic cannot pin
// it open. Contested keys (shared by a different allowed UID) are skipped.
func (g *floodGate) upsertIngressLocked(
	proto string,
	src, dst netip.AddrPort,
	owner *floodEntry,
	now time.Time,
) {
	// Never cache port-agnostic ingress entries for unattributed UIDs ("", "unknown", "-1");
	// otherwise two unrelated unattributed flows sharing src IP + dst would cross-drop.
	if owner == nil || isUnknownFloodUID(owner.key.uid) {
		return
	}
	ik := ingressKey{proto: proto, srcAddr: src.Addr(), dst: dst}
	nowNano := now.UnixNano()
	if g.isIngressDisabledLocked(nowNano) || g.isContestedLocked(ik, nowNano) {
		return
	}
	if ie, ok := g.ingress[ik]; ok {
		if ie.owner == owner && ie.ownerGen == owner.generation && now.Before(ie.expiresAt) {
			g.moveIngressFront(ie)
			return
		}
		// Reuse the existing node in place to avoid unnecessary allocations.
		ie.owner = owner
		ie.ownerUID = owner.key.uid
		ie.ownerGen = owner.generation
		ie.expiresAt = now.Add(g.cfg.ingressTTL)
		g.moveIngressFront(ie)
		return
	}

	ie := &ingressEntry{
		key:       ik,
		owner:     owner,
		ownerUID:  owner.key.uid,
		ownerGen:  owner.generation,
		expiresAt: now.Add(g.cfg.ingressTTL),
	}
	g.ingress[ik] = ie
	g.pushIngressFront(ie)
	if len(g.ingress) > g.cfg.maxIngress {
		g.evictIngressLRU()
	}
}

func (g *floodGate) isIngressDisabledLocked(nowNano int64) bool {
	if g.ingressDisabledUntil == 0 {
		return false
	}
	if nowNano >= g.ingressDisabledUntil {
		g.ingressDisabledUntil = 0
		return false
	}
	return true
}

func (g *floodGate) isContestedLocked(ik ingressKey, nowNano int64) bool {
	if len(g.contested) == 0 {
		return false
	}
	exp, ok := g.contested[ik]
	if !ok {
		return false
	}
	if nowNano >= exp {
		delete(g.contested, ik)
		return false
	}
	return true
}

func (g *floodGate) markContestedLocked(ik ingressKey, now time.Time) {
	g.contested[ik] = now.Add(g.cfg.gateTTL).UnixNano()
	if len(g.contested) <= g.cfg.maxIngress {
		return
	}
	nowNano := now.UnixNano()
	for k, v := range g.contested {
		if nowNano >= v {
			delete(g.contested, k)
		}
	}
	// If live contested entries must be evicted to stay bounded, conservatively
	// disable ingress caching until the discarded protection would have expired.
	for len(g.contested) > g.cfg.maxIngress {
		for k, v := range g.contested {
			if v > g.ingressDisabledUntil {
				g.ingressDisabledUntil = v
			}
			delete(g.contested, k)
			break
		}
	}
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

func (g *floodGate) buildAndClearSummary(e *floodEntry, now time.Time) *coalescedSummary {
	if e.suppressed == 0 {
		return nil
	}
	s := g.snapshotAndClearSummary(e, now)
	return &s
}

// snapshotAndClearSummary materializes string endpoints only at summary emission
// time so the hot floodDrop path stays allocation-free.
func (g *floodGate) snapshotAndClearSummary(e *floodEntry, now time.Time) coalescedSummary {
	var srcStr, dstStr string
	if e.lastSrc.IsValid() {
		srcStr = e.lastSrc.Addr().String()
	}
	if e.key.dst.IsValid() {
		dstStr = e.key.dst.Addr().String()
	}
	s := coalescedSummary{
		ID:           e.lastCID,
		Proto:        e.key.proto,
		UID:          e.key.uid,
		Source:       srcStr,
		Target:       dstStr,
		Suppressed:   e.suppressed,
		FirstBlocked: e.firstBlocked,
		LastBlocked:  e.lastBlocked,
		Err:          e.lastErr,
	}
	e.suppressed = 0
	e.lastSummary = now
	return s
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

func (g *floodGate) evictEntryLRU() *coalescedSummary {
	tail := g.entryTail
	if tail == nil {
		return nil
	}
	var flushed *coalescedSummary
	if tail.tripped && tail.suppressed > 0 {
		flushed = g.buildAndClearSummary(tail, g.now())
	}
	g.removeEntry(tail)
	return flushed
}

func (g *floodGate) pushIngressFront(ie *ingressEntry) {
	ie.prev = nil
	ie.next = g.ingressHead
	if g.ingressHead != nil {
		g.ingressHead.prev = ie
	} else {
		g.ingressTail = ie
	}
	g.ingressHead = ie
}

func (g *floodGate) moveIngressFront(ie *ingressEntry) {
	if g.ingressHead == ie {
		return
	}
	g.unlinkIngress(ie)
	g.pushIngressFront(ie)
}

func (g *floodGate) unlinkIngress(ie *ingressEntry) {
	if ie.prev != nil {
		ie.prev.next = ie.next
	} else if g.ingressHead == ie {
		g.ingressHead = ie.next
	}
	if ie.next != nil {
		ie.next.prev = ie.prev
	} else if g.ingressTail == ie {
		g.ingressTail = ie.prev
	}
	ie.prev = nil
	ie.next = nil
}

func (g *floodGate) removeIngress(ie *ingressEntry) {
	delete(g.ingress, ie.key)
	g.unlinkIngress(ie)
}

func (g *floodGate) evictIngressLRU() {
	tail := g.ingressTail
	if tail == nil {
		return
	}
	g.removeIngress(tail)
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
