//go:build !windows

package protect

import (
	"github.com/celzero/firestack/intra/log"
	"golang.org/x/sys/unix"
)

// clampMSS caps TCP_MAXSEG on TCP sockets to avoid PMTUD blackholes on constrained links.
func clampMSS(who, network string, sock int) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		if err := unix.SetsockoptInt(sock, unix.IPPROTO_TCP, unix.TCP_MAXSEG, clampedMSS); err != nil {
			log.VV("control: clampMSS: %s: %s(%d) err: %v", who, network, sock, err)
		}
	}
}
