//go:build !darwin && !linux

package capture

import (
	"fmt"
	"runtime"
)

// A TUN device on other platforms needs a third-party driver (WinTun on
// Windows, for example). We do not install or load drivers implicitly; the
// guide explains the requirement and the rest of the product works unchanged.
func openTUNDevice(TUNConfig) (tunDevice, error) {
	return nil, fmt.Errorf("平台 %s 暂不支持创建 TUN 设备，需要第三方驱动", runtime.GOOS)
}

func tunHasPrivilege() bool { return false }
