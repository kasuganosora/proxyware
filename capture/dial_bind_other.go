//go:build !darwin && !linux

package capture

// bindOutboundSocket is a no-op on platforms without a TUN opener. The
// runtime guard refuses to start the device there, so no socket can loop.
func bindOutboundSocket(fd uintptr, e tunEgress) error { return nil }
