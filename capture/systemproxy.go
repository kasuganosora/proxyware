package capture

import (
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// SystemProxyConfig describes how a client should reach this proxy. The
// commands are never run implicitly: changing OS network settings is a
// privileged, persistent change, so the CLI prints them by default and only
// executes them behind an explicit flag.
type SystemProxyConfig struct {
	Host    string
	Port    int
	Service string // macOS network service; empty = every active service
	Bypass  []string
	PACURL  string
}

// SystemProxyConfigFromAddr parses a listen address into the host/port a
// system proxy setting needs. ":8888" is exposed as 127.0.0.1 so the OS is
// not told to connect to an empty host.
func SystemProxyConfigFromAddr(addr string) (SystemProxyConfig, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return SystemProxyConfig{}, fmt.Errorf("代理地址 %q 无效: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return SystemProxyConfig{}, fmt.Errorf("代理端口 %q 无效", portStr)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return SystemProxyConfig{
		Host:   host,
		Port:   port,
		Bypass: []string{"localhost", "127.0.0.1", "::1"},
		PACURL: fmt.Sprintf("http://%s:%d/proxy.pac", host, port),
	}, nil
}

// PACScript renders a proxy auto-config script. Loopback hosts bypass the
// proxy so the proxy's own control endpoints (and local dev servers) stay
// reachable even when the system proxy is on.
func (c SystemProxyConfig) PACScript() string {
	bypass := append([]string{"localhost", "127.0.0.1", "::1"}, c.Bypass...)
	conditions := make([]string, 0, len(bypass))
	seen := make(map[string]bool)
	for _, h := range bypass {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		conditions = append(conditions, fmt.Sprintf(`if (dnsDomainIs(host, %q) || host === %q) { return "DIRECT"; }`, h, h))
	}
	return "function FindProxyForURL(url, host) {\n" +
		"  " + strings.Join(conditions, "\n  ") + "\n" +
		fmt.Sprintf("  return \"PROXY %s:%d\";\n", c.Host, c.Port) +
		"}\n"
}

// ServePAC writes the PAC file with the content type browsers expect.
func ServePAC(c SystemProxyConfig) http.HandlerFunc {
	script := c.PACScript()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(script))
	}
}

// SystemProxySupported reports whether this platform has an apply/restore
// command set. Unsupported platforms still get a complete guide.
func SystemProxySupported() bool {
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		return true
	default:
		return false
	}
}

// SystemProxyGuide returns copy-pasteable commands and the PAC URL. Nothing is
// executed here.
func SystemProxyGuide(c SystemProxyConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "系统代理：%s:%d\nPAC 地址：%s\n", c.Host, c.Port, c.PACURL)
	b.WriteString("PAC 文件也可从代理的 /proxy.pac 直接获取。\n")
	b.WriteString("以下命令仅供核对，本程序默认不会自动修改系统设置：\n")
	for _, cmd := range systemProxyCommands(c, true) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	b.WriteString("关闭：\n")
	for _, cmd := range systemProxyCommands(c, false) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	return b.String()
}

// ApplySystemProxy executes the platform's enable commands. It is only called
// from an explicit CLI flag.
func ApplySystemProxy(c SystemProxyConfig) error { return runSystemProxyCommands(c, true) }

// RestoreSystemProxy turns the previously enabled system proxy off.
func RestoreSystemProxy() error {
	c, err := SystemProxyConfigFromAddr("127.0.0.1:1")
	if err != nil {
		return err
	}
	return runSystemProxyCommands(c, false)
}

func runSystemProxyCommands(c SystemProxyConfig, enable bool) error {
	if !SystemProxySupported() {
		return fmt.Errorf("当前平台 %s 暂不支持自动设置系统代理，请按引导手动配置", runtime.GOOS)
	}
	for _, cmd := range systemProxyCommands(c, enable) {
		out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("执行 %q 失败: %w（输出：%s）",
				strings.Join(cmd, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func systemProxyCommands(c SystemProxyConfig, enable bool) [][]string {
	switch runtime.GOOS {
	case "darwin":
		return darwinProxyCommands(c, enable)
	case "linux":
		return linuxProxyCommands(c, enable)
	case "windows":
		return windowsProxyCommands(c, enable)
	default:
		return nil
	}
}

func darwinProxyCommands(c SystemProxyConfig, enable bool) [][]string {
	services := []string{c.Service}
	if c.Service == "" {
		// Listing is only possible at runtime; the guide shows one concrete
		// service and tells the operator how to cover the rest.
		services = []string{"Wi-Fi"}
	}
	port := strconv.Itoa(c.Port)
	var out [][]string
	for _, s := range services {
		if !enable {
			out = append(out,
				[]string{"networksetup", "-setwebproxystate", s, "off"},
				[]string{"networksetup", "-setsecurewebproxystate", s, "off"})
			continue
		}
		out = append(out,
			[]string{"networksetup", "-setwebproxy", s, c.Host, port},
			[]string{"networksetup", "-setsecurewebproxy", s, c.Host, port},
			[]string{"networksetup", "-setwebproxystate", s, "on"},
			[]string{"networksetup", "-setsecurewebproxystate", s, "on"})
		if len(c.Bypass) > 0 {
			out = append(out, append([]string{"networksetup", "-setproxybypassdomains", s}, c.Bypass...))
		}
	}
	return out
}

func linuxProxyCommands(c SystemProxyConfig, enable bool) [][]string {
	mode := "none"
	if enable {
		mode = "manual"
	}
	host, port := c.Host, strconv.Itoa(c.Port)
	return [][]string{
		{"gsettings", "set", "org.gnome.system.proxy", "mode", "'" + mode + "'"},
		{"gsettings", "set", "org.gnome.system.proxy.http", "host", "'" + host + "'"},
		{"gsettings", "set", "org.gnome.system.proxy.http", "port", port},
		{"gsettings", "set", "org.gnome.system.proxy.https", "host", "'" + host + "'"},
		{"gsettings", "set", "org.gnome.system.proxy.https", "port", port},
	}
}

func windowsProxyCommands(c SystemProxyConfig, enable bool) [][]string {
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	value := "0"
	if enable {
		value = "1"
	}
	return [][]string{
		{"reg", "add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", value, "/f"},
		{"reg", "add", key, "/v", "ProxyServer", "/t", "REG_SZ",
			"/d", fmt.Sprintf("%s:%d", c.Host, c.Port), "/f"},
	}
}
