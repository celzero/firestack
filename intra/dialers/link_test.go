// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dialers

import (
	"testing"

	"github.com/celzero/firestack/intra/settings"
)

func TestIPProtosHappyEyeballs(t *testing.T) {
	defer IPProtos(settings.IP46)

	IPProtos(settings.IP46)
	if !settings.HappyEyeballs.Load() || !Use4() || !Use6() {
		t.Fatalf("IP46: got he=%t use4=%t use6=%t, want true/true/true",
			settings.HappyEyeballs.Load(), Use4(), Use6())
	}

	IPProtos(settings.IP4)
	if settings.HappyEyeballs.Load() || !Use4() || Use6() {
		t.Fatalf("IP4: got he=%t use4=%t use6=%t, want false/true/false",
			settings.HappyEyeballs.Load(), Use4(), Use6())
	}

	IPProtos(settings.IP6)
	if settings.HappyEyeballs.Load() || Use4() || !Use6() {
		t.Fatalf("IP6: got he=%t use4=%t use6=%t, want false/false/true",
			settings.HappyEyeballs.Load(), Use4(), Use6())
	}

	if diff := IPProtos("invalid"); diff {
		t.Fatalf("invalid: got diff=true, want false")
	}
	if settings.HappyEyeballs.Load() || Use4() || !Use6() {
		t.Fatalf("after invalid: got he=%t use4=%t use6=%t, want false/false/true",
			settings.HappyEyeballs.Load(), Use4(), Use6())
	}
}
