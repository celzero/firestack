// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dialers

import (
	"sync"
	"testing"

	"github.com/celzero/firestack/intra/settings"
)

func TestIPProtosHappyEyeballs(t *testing.T) {
	defer IPProtos(settings.IP46)

	IPProtos(settings.IP46)
	if !settings.HappyEyeballs() || !Use4() || !Use6() {
		t.Fatalf("IP46: got he=%t use4=%t use6=%t, want true/true/true",
			settings.HappyEyeballs(), Use4(), Use6())
	}

	IPProtos(settings.IP4)
	if settings.HappyEyeballs() || !Use4() || Use6() {
		t.Fatalf("IP4: got he=%t use4=%t use6=%t, want false/true/false",
			settings.HappyEyeballs(), Use4(), Use6())
	}

	IPProtos(settings.IP6)
	if settings.HappyEyeballs() || Use4() || !Use6() {
		t.Fatalf("IP6: got he=%t use4=%t use6=%t, want false/false/true",
			settings.HappyEyeballs(), Use4(), Use6())
	}

	if diff := IPProtos("invalid"); diff {
		t.Fatalf("invalid: got diff=true, want false")
	}
	if settings.HappyEyeballs() || Use4() || !Use6() {
		t.Fatalf("after invalid: got he=%t use4=%t use6=%t, want false/false/true",
			settings.HappyEyeballs(), Use4(), Use6())
	}
}

func TestIPProtosConcurrentConsistency(t *testing.T) {
	defer IPProtos(settings.IP46)

	var wg sync.WaitGroup
	for _, p := range []string{settings.IP4, settings.IP6, settings.IP46} {
		proto := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				IPProtos(proto)
			}
		}()
	}
	wg.Wait()

	wantHE := Use4() && Use6()
	if got := settings.HappyEyeballs(); got != wantHE {
		t.Fatalf("after concurrent calls: he=%t, want %t (use4=%t use6=%t)",
			got, wantHE, Use4(), Use6())
	}
}

func TestEngineToIPProtosHappyEyeballs(t *testing.T) {
	defer IPProtos(settings.IP46)

	cases := []struct {
		name   string
		engine int
		wantHE bool
		want4  bool
		want6  bool
	}{
		{"Ns46", settings.Ns46, true, true, true},
		{"Ns4", settings.Ns4, false, true, false},
		{"Ns6", settings.Ns6, false, false, true},
		{"InvalidZero", 0, false, true, false},
	}

	for _, tc := range cases {
		l3 := settings.L3(tc.engine)
		IPProtos(l3)
		if gotHE, got4, got6 := settings.HappyEyeballs(), Use4(), Use6(); gotHE != tc.wantHE || got4 != tc.want4 || got6 != tc.want6 {
			t.Fatalf("%s (engine=%d, l3=%s): got he=%t use4=%t use6=%t, want %t/%t/%t",
				tc.name, tc.engine, l3, gotHE, got4, got6, tc.wantHE, tc.want4, tc.want6)
		}
	}
}
