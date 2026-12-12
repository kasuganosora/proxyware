//go:build darwin

package capture

import (
	"encoding/binary"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// macOS exposes utun devices through a PF_SYSTEM control socket. The kernel
// allocates the unit number, and every packet is prefixed with a 4-byte
// address family in native byte order. That prefix is stripped/added here so
// the userspace stack only ever sees plain IPv4 packets.
const (
	sysProtoControl = 2
	utunOptIfname   = 2
	utunControlName = "com.apple.net.utun_control"
)

type tunFile struct {
	f    *os.File
	name string
}

func openTUNDevice(cfg TUNConfig) (tunDevice, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysProtoControl)
	if err != nil {
		return nil, fmt.Errorf("创建 utun 控制套接字失败: %w", err)
	}
	file := os.NewFile(uintptr(fd), "utun")
	var info unix.CtlInfo
	copy(info.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		file.Close()
		return nil, fmt.Errorf("查询 utun 控制器失败: %w", err)
	}
	// Unit 0 asks the kernel to pick the next free utunN.
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0}); err != nil {
		file.Close()
		return nil, fmt.Errorf("连接 utun 控制器失败: %w", err)
	}
	name, err := unix.GetsockoptString(fd, sysProtoControl, utunOptIfname)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("读取 utun 接口名失败: %w", err)
	}
	return &tunFile{f: file, name: name}, nil
}

func tunHasPrivilege() bool { return os.Geteuid() == 0 }

func (d *tunFile) Name() string { return d.name }

func (d *tunFile) Read(b []byte) (int, error) {
	tmp := make([]byte, len(b)+4)
	n, err := d.f.Read(tmp)
	if n <= 4 {
		return 0, err
	}
	if binary.NativeEndian.Uint32(tmp[:4]) != unix.AF_INET {
		return 0, nil // IPv6 and other families are out of scope
	}
	return copy(b, tmp[4:n]), err
}

func (d *tunFile) Write(b []byte) (int, error) {
	tmp := make([]byte, len(b)+4)
	binary.NativeEndian.PutUint32(tmp[:4], unix.AF_INET)
	copy(tmp[4:], b)
	if _, err := d.f.Write(tmp); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (d *tunFile) Close() error { return d.f.Close() }
