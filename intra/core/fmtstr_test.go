// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"strings"
	"testing"
	"time"
)

func TestFmtTimeUntil(t *testing.T) {
	if got := FmtTimeUntil(time.Time{}); got != "none" {
		t.Fatalf("FmtTimeUntil(zero) = %q, want %q", got, "none")
	}

	future := FmtTimeUntil(time.Now().Add(5 * time.Second))
	if future == "" || future == "none" || strings.HasPrefix(future, "-") {
		t.Fatalf("FmtTimeUntil(future) = %q, want positive duration", future)
	}

	past := FmtTimeUntil(time.Now().Add(-5 * time.Second))
	if past == "" || past == "none" || !strings.HasPrefix(past, "-") {
		t.Fatalf("FmtTimeUntil(past) = %q, want negative duration", past)
	}
}
