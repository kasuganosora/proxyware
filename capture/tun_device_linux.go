//go:build linux

package capture

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux TUN devices are created through /dev/net/tun with TUNSETIFF.
// IFF_NO_PI means reads and writes are plain IP packets, exactly the shape
// the userspace stack expects.
type tunFile struct {
	f    *os.File
	name string
}

type tunIfreq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

func openTUNDevice(cfg TUNConfig) (tunDevice, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("打开 /dev/net/tun 失败: %w", err)
	}
	var req tunIfreq
	copy(req.name[:], cfg.Name)
	req.flags = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd),
		uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("创建 TUN 接口 %s 失败: %w", cfg.Name, errno)
	}
	return &tunFile{f: os.NewFile(uintptr(fd), cfg.Name), name: cfg.Name}, nil
}

func tunHasPrivilege() bool { return os.Geteuid() == 0 }

func (d *tunFile) Name() string                { return d.name }
func (d *tunFile) Read(b []byte) (int, error)  { return d.f.Read(b) }
func (d *tunFile) Write(b []byte) (int, error) { return d.f.Write(b) }
func (d *tunFile) Close() error                { return d.f.Close() }
