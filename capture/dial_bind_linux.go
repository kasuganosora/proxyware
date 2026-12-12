//go:build linux

package capture

import "golang.org/x/sys/unix"

// bindOutboundSocket pins the socket to the physical interface before
// connect(). SO_BINDTODEVICE needs CAP_NET_RAW, which the same privileged
// process that opened /dev/net/tun already has.
func bindOutboundSocket(fd uintptr, e tunEgress) error {
	if e.Name == "" {
		return nil
	}
	return unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, e.Name)
}
