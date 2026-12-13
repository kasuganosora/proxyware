package capture

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"sort"
	"strings"
)

// Onboarding endpoints live on the proxy's own listener, so another device on
// the network can install the CA and configure a PAC without any file copy.
// They only intercept origin-form local paths: an absolute-form forward-proxy
// request to the same path must still reach the exchange pipeline.
const (
	OnboardingPath   = "/proxyware"
	OnboardingCAPath = "/proxyware/ca.pem"
)

// OnboardingInfo is the read-only snapshot an operator needs to attach a
// phone or another machine. LANAddresses are discovered, never configured, so
// the guide cannot hard-code a machine-specific address into the repository.
type OnboardingInfo struct {
	Host         string
	Port         int
	CAPathURL    string
	PACURL       string
	GuideURL     string
	Fingerprint  string
	MITMEnabled  bool
	PACEnabled   bool
	LANAddresses []string
}

func (p *Proxy) OnboardingInfo() OnboardingInfo {
	c, err := SystemProxyConfigFromAddr(p.ListenAddr())
	if err != nil {
		return OnboardingInfo{}
	}
	info := OnboardingInfo{
		Host:         c.Host,
		Port:         c.Port,
		PACURL:       fmt.Sprintf("http://%s:%d/proxy.pac", c.Host, c.Port),
		GuideURL:     fmt.Sprintf("http://%s:%d%s", c.Host, c.Port, OnboardingPath),
		CAPathURL:    fmt.Sprintf("http://%s:%d%s", c.Host, c.Port, OnboardingCAPath),
		LANAddresses: LANIPv4Addresses(),
	}
	_, info.PACEnabled = p.PACConfig()
	if ca := p.CA(); ca != nil {
		info.MITMEnabled = true
		info.Fingerprint = ca.Fingerprint()
	}
	return info
}

// LANIPv4Addresses returns non-loopback IPv4 addresses of local interfaces,
// sorted and de-duplicated. It is a read-only discovery used by the onboarding
// page: the operator still decides which address a remote device should use.
func LANIPv4Addresses() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLinkLocalUnicast() {
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RemoteEndpoints rewrites the loopback host in URLs with each discovered LAN
// address, which is what a phone needs when configuring Wi-Fi proxy settings.
func (i OnboardingInfo) RemoteEndpoints() []string {
	if i.Host == "" || i.Port == 0 {
		return nil
	}
	out := make([]string, 0, len(i.LANAddresses))
	for _, ip := range i.LANAddresses {
		out = append(out, fmt.Sprintf("%s:%d", ip, i.Port))
	}
	return out
}

// isLocalControlHost reports whether an origin-form request is addressed to
// this proxy's own listener. A named host is always a real origin: some
// forward-proxy clients send origin-form requests with a Host header, and
// those must reach the exchange pipeline rather than the local setup page or
// PAC. LAN addresses come from read-only interface discovery, not config.
func isLocalControlHost(authority string) bool {
	host := strings.ToLower(hostOnly(authority))
	if host == "" || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, a := range LANIPv4Addresses() {
		if a == ip.String() {
			return true
		}
	}
	return false
}

// IsOnboardingPath reports whether a local, origin-form GET belongs to the
// onboarding endpoints rather than to an origin server.
func IsOnboardingPath(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.IsAbs() {
		return false
	}
	switch strings.TrimSuffix(r.URL.Path, "/") {
	case OnboardingPath, OnboardingCAPath:
		return true
	}
	return false
}

func (p *Proxy) serveOnboarding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.TrimSuffix(r.URL.Path, "/") == OnboardingCAPath {
		ca := p.CA()
		if ca == nil {
			http.Error(w, "HTTPS 解密未启用，没有可下载的 CA 证书", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="proxyware-ca.pem"`)
		_, _ = w.Write(ca.CACertPEM())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(OnboardingHTML(p.OnboardingInfo())))
}

// OnboardingHTML renders a small, dependency-free setup page. Every dynamic
// value is escaped: the addresses come from the local interface list.
func OnboardingHTML(info OnboardingInfo) string {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"zh\"><meta charset=\"utf-8\">")
	b.WriteString("<title>Proxyware 设备接入</title>")
	b.WriteString("<style>body{font:15px/1.7 -apple-system,sans-serif;max-width:640px;margin:40px auto;padding:0 20px;color:#222}")
	b.WriteString("code{background:#eee;padding:2px 6px;border-radius:4px}h2{margin-top:32px;font-size:18px}</style>")
	b.WriteString("<h1>Proxyware 设备接入</h1>")
	fmt.Fprintf(&b, "<p>本机代理：<code>%s</code></p>", esc(fmt.Sprintf("%s:%d", info.Host, info.Port)))
	if hosts := info.RemoteEndpoints(); len(hosts) > 0 {
		b.WriteString("<h2>其它设备可用的地址</h2><ul>")
		for _, h := range hosts {
			fmt.Fprintf(&b, "<li><code>%s</code></li>", esc(h))
		}
		b.WriteString("</ul><p>在手机 Wi-Fi 的 HTTP 代理里填上面的地址和端口。</p>")
	} else {
		b.WriteString("<p>未发现可用的局域网地址；如需跨设备接入，请用非 loopback 地址启动本程序。</p>")
	}
	b.WriteString("<h2>CA 证书</h2>")
	if info.MITMEnabled {
		fmt.Fprintf(&b, "<p><a href=\"%s\">下载 CA 证书 (PEM)</a></p>", esc(OnboardingCAPath))
		fmt.Fprintf(&b, "<p>SHA-256：<code>%s</code></p>", esc(info.Fingerprint))
		b.WriteString("<p>安装到设备的受信任根证书列表后再抓 HTTPS；核对指纹一致才信任，不再抓包时记得移除。</p>")
	} else {
		b.WriteString("<p>HTTPS 解密未启用，没有可下载的证书；当前 HTTPS 走 CONNECT 隧道透传。</p>")
	}
	b.WriteString("<h2>自动配置</h2>")
	if info.PACEnabled {
		fmt.Fprintf(&b, "<p>PAC 地址：<code>%s</code>（本机）或 <code>http://&lt;上面的地址&gt;%s</code></p>",
			esc(info.PACURL), "/proxy.pac")
	} else {
		b.WriteString("<p>PAC 未启用，请在设备上直接填写代理地址。</p>")
	}
	return b.String()
}

// OnboardingGuide is the CLI counterpart of the setup page: copy-pasteable
// endpoints with the same safety wording, no machine-specific values baked in.
func OnboardingGuide(info OnboardingInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "设备接入页：%s\nCA 证书下载：%s\n", info.GuideURL, info.CAPathURL)
	if info.PACEnabled {
		fmt.Fprintf(&b, "PAC 地址：%s\n", info.PACURL)
	}
	if hosts := info.RemoteEndpoints(); len(hosts) > 0 {
		fmt.Fprintf(&b, "其它设备可用代理：%s\n", strings.Join(hosts, ", "))
		for _, h := range hosts {
			fmt.Fprintf(&b, "  接入页 http://%s%s · 证书 http://%s%s\n", h, OnboardingPath, h, OnboardingCAPath)
		}
	} else {
		b.WriteString("未发现局域网地址：如需跨设备接入，请用非 loopback 地址启动本程序。\n")
	}
	if info.MITMEnabled {
		fmt.Fprintf(&b, "CA SHA-256：%s\n", info.Fingerprint)
		b.WriteString("请核对指纹后再信任证书；不再抓包时记得移除。\n")
	} else {
		b.WriteString("HTTPS 解密未启用，证书下载会返回 404；HTTPS 走 CONNECT 隧道透传。\n")
	}
	return b.String()
}
