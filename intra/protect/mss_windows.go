//go:build windows

package protect

// clampMSS is a no-op on Windows where unix.TCP_MAXSEG is unavailable.
func clampMSS(who, network string, sock int) {}
