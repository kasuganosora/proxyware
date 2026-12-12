//go:build darwin

package capture

import "golang.org/x/sys/unix"

// bindOutboundSocket pins the socket to the physical interface before
// connect(). IP_BOUND_IF takes an interface index and does not require root,
// so the loop guard works even when the TUN device was created by a helper.
func bindOutboundSocket(fd uintptr, e tunEgress) error {
	if e.Index <= 0 {
		return nil
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, e.Index)
}
