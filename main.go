// Proxyware — an HTTP debugging proxy built with the GoUI widget set.
//
// It captures plain HTTP, decrypted HTTPS (with a locally generated CA),
// HTTP/2 and WebSocket frames, and shows a searchable session list with a
// request/response inspector. Rules, breakpoints, replay, exports and a
// headless mode are available on every platform; the GUI requires a platform
// with a windowing backend.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"proxyware/capture"
	"proxyware/panel"

	ui "github.com/kasuganosora/ui"
)

// statusWriter resolves the destination on every Write instead of capturing
// os.Stdout at startup. CLI tests swap os.Stdout for a pipe to capture output,
// and MCP stdio mode needs stdout reserved for JSON-RPC; both work without a
// second output API.
type statusWriter struct{ mcp bool }

func (w statusWriter) Write(p []byte) (int, error) {
	if w.mcp {
		return os.Stderr.Write(p)
	}
	return os.Stdout.Write(p)
}

var statusOut io.Writer = statusWriter{}

// controlPlane is written once at startup and only read afterwards; an
// atomic pointer keeps the status printer race-free without changing every
// CLI test that calls printProxyStatus directly.
var controlPlane atomic.Pointer[controlServer]

func main() {
	addr := flag.String("addr", "127.0.0.1:8888", "代理监听地址")
	noSelftest := flag.Bool("no-selftest", false, "启动时不自动发送自测请求")
	check := flag.Bool("check", false, "无界面模式：启动代理、跑一次自测并打印抓包结果后退出")
	replayID := flag.Int("replay", 0, "配合 -check：按 #ID 回放指定会话")
	replayMethod := flag.String("replay-method", "", "回放时覆盖请求方法（如 PUT）")
	replayURL := flag.String("replay-url", "", "回放时覆盖目标绝对 URL")
	replayBody := flag.String("replay-body", "", "回放时覆盖请求体")
	replayCount := flag.Int("replay-count", 1, "配合 -replay：Advanced Repeat 发送次数（上限 100）")
	replayInterval := flag.Int("replay-interval", 0, "配合 -replay：每次发送间隔，单位毫秒")
	replayConcurrency := flag.Int("replay-concurrency", 1, "配合 -replay：同时在途的发送数（上限 16）")
	composeURL := flag.String("compose-url", "", "配合 -check：不依赖抓包会话，直接构造并发送一个请求")
	composeMethod := flag.String("compose-method", "GET", "配合 -compose-url：请求方法")
	composeBody := flag.String("compose-body", "", "配合 -compose-url：请求体")
	composeHeaders := flag.String("compose-headers", "", "配合 -compose-url：请求头，每行 Key: Value")
	filterPreset := flag.String("filter-preset", "", "配合 -check：按配置集里的筛选预设名称筛选会话")
	pinID := flag.Int("pin", 0, "配合 -check：置顶指定 #ID，清空 / 裁剪时保留")
	unpinID := flag.Int("unpin", 0, "配合 -check：取消指定 #ID 的置顶")
	importConfig := flag.String("import-config", "", "启动时加载配置集（规则/断点/解密范围/节流/工具/上游代理/TUN）")
	exportConfig := flag.String("export-config", "", "把当前配置集导出为 JSON 文件")
	noCaching := flag.Bool("no-caching", false, "网络工具：移除条件请求与缓存头，强制不缓存")
	blockCookies := flag.Bool("block-cookies", false, "网络工具：移除请求 Cookie 与响应 Set-Cookie")
	throttlePreset := flag.String("throttle", "off", "网络节流预设：off/4g/3g/slow-3g/edge/56k")
	throttleLatency := flag.Int("throttle-latency", 0, "覆盖节流预设的客户端延迟，单位毫秒")
	throttleRate := flag.Int("throttle-rate", 0, "覆盖节流预设的客户端带宽，单位 B/s（0 = 不限）")
	backend := flag.String("backend", "auto", "渲染后端：auto / metal / vulkan / gl")
	maxSessions := flag.Int("max-sessions", 0, "最多保留的会话数，0 表示不限制")
	autoSave := flag.Bool("autosave", false, "把会话自动保存到 -session-file 指定的文件")
	sessionFile := flag.String("session-file", panel.DefaultSessionFile,
		"会话 JSON 路径（自动保存、导入、导出共用）")
	importPath := flag.String("import", "", "启动时导入此前导出的会话 JSON 文件")
	importHAR := flag.String("import-har", "", "启动时导入 HAR 1.2 文件")
	reportCSV := flag.String("report-csv", "", "配合 -check：导出 CSV 会话表")
	reportMD := flag.String("report-md", "", "配合 -check：导出 Markdown 抓包报告")
	checkFilter := flag.String("filter", "", "配合 -check：按结构化查询筛选会话（如 status:4 host:api type:json protocol:h2 tag:重点 flag:mitm/compose/tun client:127 rule:map bp:request tool:cookie header:x-trace cookie:sid）")
	checkDiff := flag.String("diff", "", "配合 -check：打印两个会话 #ID 的结构化差异（如 1,2）")
	checkDelete := flag.String("delete-matching", "", "配合 -check：按结构化查询删除会话")
	checkFlush := flag.Bool("flush-autosave", false, "配合 -check：立即写出自动保存快照")
	checkTiming := flag.Bool("timing", false, "配合 -check：打印每条会话的 DNS/TCP/TLS/TTFB 分阶段耗时")
	snippetLang := flag.String("snippet", "", "配合 -check：生成请求代码（curl/python/javascript/go/swift）")
	snippetID := flag.Int("snippet-id", 0, "配合 -check：-snippet 的会话 #ID（0 = 最后一条可生成会话）")
	caPEM := flag.String("ca-pem", "", "把本地 CA 证书 PEM 写入该文件（需 -mitm）")

	// TLS interception is opt-in: it requires the operator to trust a local
	// CA, which is a privileged decision rather than a default behaviour.
	mitm := flag.Bool("mitm", false, "启用本地 CA 的 HTTPS 解密（需先信任 CA 证书）")
	caDir := flag.String("ca-dir", "", "本地 CA 目录（默认使用用户配置目录）")
	mitmHosts := flag.String("mitm-hosts", "", "仅解密这些主机（逗号分隔，空表示全部）")
	mitmBypass := flag.String("mitm-bypass", "", "始终透传这些主机（逗号分隔）")
	insecureUpstream := flag.Bool("insecure-upstream", false, "跳过上游 TLS 证书校验（自签源站）")
	upstreamURL := flag.String("upstream", "", "设置上游 / 外部代理（http://、https://、socks5://user:pass@host:port）")
	upstreamBypass := flag.String("upstream-bypass", "", "配合 -upstream：绕过上游直连的主机（逗号分隔，支持 *.example.com）")
	clientCerts := flag.String("client-certs", "", "mTLS 客户端证书 JSON 数组：[{\"host\":\"*.example.com\",\"cert_file\":\"...\",\"key_file\":\"...\"}]")
	wsInject := flag.String("ws-inject", "", "WebSocket 帧注入规则 JSON 数组：[{\"host\":\"example.com\",\"direction\":\"client\",\"payload\":\"hi\",\"once\":true}]")
	wsSend := flag.String("ws-send", "", "向已建立的 WebSocket 会话注入一帧：会话ID:方向:内容（方向 client/server）")
	proxyStatus := flag.Bool("proxy-status", false, "配合 -check：打印代理工作状态（监听、上游链路、TUN、可达性、PAC）")
	tunEnable := flag.Bool("tun", false, "启用 TUN 全局捕获模式（需管理员权限；路由命令见 -tun-guide）")
	tunName := flag.String("tun-name", "", "配合 -tun：虚拟接口名（macOS 由内核分配，仅作对照）")
	tunAddress := flag.String("tun-address", "", "配合 -tun：虚拟接口 IPv4 CIDR（默认 198.18.0.1/16）")
	tunMTU := flag.Int("tun-mtu", 0, "配合 -tun：虚拟接口 MTU（默认 1500）")
	tunRoutes := flag.String("tun-routes", "", "配合 -tun：路由 CIDR 列表，逗号分隔（默认接管默认路由）")
	tunDNS := flag.String("tun-dns", "", "配合 -tun：引导里显示的 DNS，逗号分隔")
	tunExclude := flag.String("tun-exclude", "", "配合 -tun：自身出站直连排除地址，逗号分隔的 IP/CIDR")
	tunInterface := flag.String("tun-interface", "", "配合 -tun：物理出口接口名（默认自动探测）")
	tunInbound := flag.String("tun-inbound", "", "配合 -tun：进站规则 JSON 数组（action=capture/direct/block，hosts/ports 可选）")
	tunOutbound := flag.String("tun-outbound", "", "配合 -tun：出站规则 JSON 数组（action=direct/block，hosts/ports 可选）")
	tunUDP := flag.String("tun-udp", "", "配合 -tun：UDP/DNS 配置 JSON，如 {\"enabled\":true,\"dns\":true,\"forward\":true,\"block_quic\":false}")
	tunUDPResolvers := flag.String("tun-udp-resolvers", "", "配合 -tun-udp：DNS 解析器 IPv4，逗号分隔（默认读系统 resolv.conf）")
	tunGuide := flag.Bool("tun-guide", false, "打印 TUN 全局捕获的路由配置命令（不修改系统设置）")
	rulesFile := flag.String("rules", "", "规则 JSON 文件路径（启用持久化）")
	breakpointsFile := flag.String("breakpoints", "", "断点规则 JSON 文件路径")
	scriptsFile := flag.String("scripts", "", "JS 脚本规则 JSON 文件路径（启用持久化）")
	mocksFile := flag.String("mocks", "", "Mock 规则 JSON 文件路径（启用持久化）")
	scriptGuide := flag.Bool("script-guide", false, "打印 JS 规则引擎与 Mock 的 API 说明")
	exportPostman := flag.String("postman", "", "配合 -check：从抓包会话生成 Postman v2.1 接口文档")
	postmanHost := flag.String("postman-host", "", "配合 -postman：只整理包含该字符串的主机")
	postmanRaw := flag.Bool("postman-raw-paths", false, "配合 -postman：不做路径参数化")
	postmanStatic := flag.Bool("postman-static", false, "配合 -postman：保留静态资源请求")
	postmanExamples := flag.Int("postman-examples", 2, "配合 -postman：每个接口的响应示例数（上限 5）")
	breakTimeout := flag.Duration("breakpoint-timeout", 30*time.Second,
		"暂停请求等待放行的最长时间，超时自动放行")
	spoolDir := flag.String("spool-dir", "", "把超过预览上限的完整响应体落盘到该目录")

	headless := flag.Bool("headless", false, "无图形界面：仅启动代理并等待 Ctrl+C（跨平台可用）")
	apiAddr := flag.String("api-addr", "", "启用本地控制 API（仅本机监听），如 127.0.0.1:8899")
	apiToken := flag.String("api-token", "", "控制 API 的 Bearer 凭据（留空表示不鉴权）")
	mcpMode := flag.Bool("mcp", false, "以 MCP stdio 模式运行：stdout 专供 JSON-RPC，日志走 stderr")
	systemGuide := flag.Bool("system-proxy-guide", false, "打印系统代理 / PAC 配置命令")
	setupGuide := flag.Bool("setup-guide", false, "打印其它设备接入地址、CA 下载页与 PAC 地址")
	applySystem := flag.Bool("apply-system-proxy", false, "显式修改系统代理设置（需管理员权限）")
	restoreSystem := flag.Bool("restore-system-proxy", false, "关闭先前设置的系统代理后退出")
	flag.Parse()
	// Must happen before the first print: any stdout line outside the JSON-RPC
	// stream would make an MCP client fail to parse the handshake.
	if *mcpMode {
		statusOut = statusWriter{mcp: true}
	}
	// -throttle defaults to "off", which is not an explicit operator choice.
	// Feeding a non-empty default into configureProxy would reset the
	// throttle loaded from -import-config on every startup.
	throttlePresetExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "throttle" {
			throttlePresetExplicit = true
		}
	})
	throttlePresetValue := ""
	if throttlePresetExplicit {
		throttlePresetValue = *throttlePreset
	}
	// -postman* only act inside -check. Without this guard a forgotten
	// -check would start the GUI and silently never write the document.
	postmanRequested := false
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "postman", "postman-host", "postman-raw-paths", "postman-static", "postman-examples":
			postmanRequested = true
		}
	})
	if postmanRequested && !*check {
		fmt.Fprintln(os.Stderr, "-postman 系列参数需要配合 -check 使用")
		os.Exit(2)
	}

	if *restoreSystem {
		if err := capture.RestoreSystemProxy(); err != nil {
			fmt.Fprintf(os.Stderr, "关闭系统代理失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintln(statusOut, "系统代理已关闭")
		return
	}

	// Both guides are read-only queries. They must return before any listener
	// or GUI is created: otherwise they reserve the proxy port, fail when that
	// port is in use, and then block forever on the Metal run loop.
	if *scriptGuide {
		fmt.Fprint(statusOut, capture.ScriptGuide())
		return
	}
	if *tunGuide {
		cfg, err := tunConfigFromFlags(capture.DefaultTUNConfig(), false, tunFlagSet{
			Name: *tunName, Address: *tunAddress, MTU: *tunMTU,
			Routes: *tunRoutes, DNS: *tunDNS, Exclude: *tunExclude,
			Interface: *tunInterface, Inbound: *tunInbound, Outbound: *tunOutbound,
			UDP: *tunUDP, UDPResolvers: *tunUDPResolvers,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "TUN 引导配置无效：%v\n", err)
			os.Exit(1)
		}
		cfg.Exclude = capture.TUNExclusionsFor(cfg, *addr, *upstreamURL)
		fmt.Fprint(statusOut, capture.TUNGuide(cfg))
		fmt.Fprintf(statusOut, "规则动作：%s\n", strings.Join(capture.TUNRuleActions(), " / "))
		return
	}
	if *systemGuide && !*applySystem {
		if err := printSystemProxyGuide(*addr); err != nil {
			fmt.Fprintf(os.Stderr, "系统代理配置无效：%v\n", err)
			os.Exit(1)
		}
		return
	}

	bt, err := parseBackend(*backend)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	store := capture.NewStore()
	storeOpts := storeOptions{
		MaxSessions: *maxSessions,
		AutoSave:    *autoSave,
		Import:      *importPath,
		SessionFile: *sessionFile,
	}
	if err := applyStoreOptions(store, storeOpts); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
	if *importHAR != "" {
		n, err := store.ImportHAR(*importHAR)
		if err != nil {
			fmt.Fprintf(os.Stderr, "导入 HAR 失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(statusOut, "已导入 %d 条 HAR 会话\n", n)
	}

	proxy := capture.NewProxy(*addr, store)
	// Import first so an explicit -rules / -throttle / -mitm flag overrides
	// the preset instead of being silently replaced by it.
	if *importConfig != "" {
		if err := proxy.ImportConfig(*importConfig); err != nil {
			fmt.Fprintf(os.Stderr, "加载配置集失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(statusOut, "已加载配置集 %s\n", *importConfig)
	}
	if err := configureProxy(proxy, proxyOptions{
		InsecureUpstream: *insecureUpstream,
		UpstreamURL:      *upstreamURL,
		UpstreamBypass:   *upstreamBypass,
		ClientCerts:      *clientCerts,
		WSInjects:        *wsInject,
		RulesFile:        *rulesFile,
		BreakpointsFile:  *breakpointsFile,
		ScriptsFile:      *scriptsFile,
		MocksFile:        *mocksFile,
		BreakTimeout:     *breakTimeout,
		SpoolDir:         *spoolDir,
		MITM:             *mitm,
		CADir:            *caDir,
		MITMHosts:        *mitmHosts,
		MITMBypass:       *mitmBypass,
		NoCaching:        *noCaching,
		BlockCookies:     *blockCookies,
		ThrottlePreset:   throttlePresetValue,
		ThrottleLatency:  time.Duration(*throttleLatency) * time.Millisecond,
		ThrottleRate:     *throttleRate,
		TUN:              *tunEnable,
		TUNName:          *tunName,
		TUNAddress:       *tunAddress,
		TUNMTU:           *tunMTU,
		TUNRoutes:        *tunRoutes,
		TUNDNS:           *tunDNS,
		TUNExclude:       *tunExclude,
		TUNInterface:     *tunInterface,
		TUNInbound:       *tunInbound,
		TUNOutbound:      *tunOutbound,
		TUNUDP:           *tunUDP,
		TUNUDPResolvers:  *tunUDPResolvers,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "代理配置失败：%v\n", err)
		os.Exit(1)
	}
	if err := proxy.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
	defer proxy.Stop()

	// The control plane and the MCP stdio transport share one capability
	// table. Both are optional; neither changes how traffic is captured.
	control := newControlServer(proxy, store, *apiToken)
	control.mcpEnabled = *mcpMode
	controlPlane.Store(control)
	controlAddr := ""
	if *apiAddr != "" {
		ln, err := listenControl(control, *apiAddr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "控制 API 启动失败：", err)
			os.Exit(1)
		}
		defer ln.Close()
		controlAddr = ln.Addr().String()
		go func() { _ = http.Serve(ln, control.Handler()) }()
		fmt.Fprintf(statusOut, "控制 API：http://%s/api/capabilities（%d 项能力）\n",
			controlAddr, len(control.caps))
	}

	// The device is a process-owned resource. Routes are never installed by
	// this program, so closing it on exit leaves the routing table untouched.
	if *tunEnable {
		if err := proxy.StartTUN(); err != nil {
			fmt.Fprintf(os.Stderr, "TUN 全局捕获启动失败：%v\n", err)
			os.Exit(1)
		}
		defer proxy.StopTUN()
		fmt.Fprintf(statusOut, "TUN 全局捕获已启动：%s\n", proxy.TUNStatus().Name)
		fmt.Fprintln(statusOut, "路由未自动修改；执行 -tun-guide 查看需手动添加的命令。")
	}

	if *exportConfig != "" {
		if err := proxy.ExportConfig(*exportConfig); err != nil {
			fmt.Fprintf(os.Stderr, "导出配置集失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(statusOut, "已导出配置集 %s\n", *exportConfig)
	}

	sysCfg, err := capture.SystemProxyConfigFromAddr(proxy.ListenAddr())
	if err != nil {
		fmt.Fprintf(os.Stderr, "系统代理配置无效：%v\n", err)
		os.Exit(1)
	}
	// Serving a PAC file is read-only and harmless, so it is always on.
	proxy.EnablePAC(sysCfg)
	if *setupGuide {
		fmt.Fprint(statusOut, capture.OnboardingGuide(proxy.OnboardingInfo()))
		return
	}
	if *caPEM != "" {
		ca := proxy.CA()
		if ca == nil {
			fmt.Fprintln(os.Stderr, "错误：-ca-pem 需要 -mitm 先生成/加载本地 CA")
			os.Exit(1)
		}
		if err := os.WriteFile(*caPEM, ca.CACertPEM(), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "写入 CA 证书失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(statusOut, "CA 证书已写入 %s\n", *caPEM)
	}
	if *wsSend != "" {
		if err := sendWSFrameFlag(proxy, *wsSend); err != nil {
			fmt.Fprintf(os.Stderr, "-ws-send 失败：%v\n", err)
			os.Exit(1)
		}
	}
	if *applySystem {
		fmt.Fprint(statusOut, capture.SystemProxyGuide(sysCfg))
		if err := capture.ApplySystemProxy(sysCfg); err != nil {
			fmt.Fprintf(os.Stderr, "设置系统代理失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintln(statusOut, "系统代理已启用；退出前可执行 -restore-system-proxy 关闭。")
	}

	if *mcpMode {
		fmt.Fprintf(statusOut, "Proxyware MCP 已就绪，代理监听 %s · %d 项工具 · 控制面 %s\n",
			proxy.ListenAddr(), len(control.caps),
			map[bool]string{true: controlAddr, false: "未启用"}[controlAddr != ""])
		if err := runMCP(control, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "MCP 运行出错：", err)
			os.Exit(1)
		}
		return
	}

	if *check {
		os.Exit(runCheck(store, proxy, replayOptions{
			ID: *replayID, Method: *replayMethod, URL: *replayURL, Body: *replayBody,
			ReplayCount: *replayCount, ReplayInterval: *replayInterval,
			ReplayConcurrency: *replayConcurrency,
			ComposeURL:        *composeURL, ComposeMethod: *composeMethod,
			ComposeBody: *composeBody, ComposeHeaders: *composeHeaders,
			Pin: *pinID, Unpin: *unpinID, FilterPreset: *filterPreset,
			ReportCSV: *reportCSV, ReportMD: *reportMD,
			Postman: *exportPostman, PostmanHost: *postmanHost,
			PostmanRawPaths: *postmanRaw, PostmanStatic: *postmanStatic,
			PostmanExamples: *postmanExamples,
			Filter:          *checkFilter, Diff: *checkDiff,
			DeleteMatching: *checkDelete, FlushAutoSave: *checkFlush,
			Timing:  *checkTiming,
			Snippet: *snippetLang, SnippetID: *snippetID, ShowProxyStatus: *proxyStatus,
		}))
	}

	if *headless {
		up := proxy.Upstream()
		chain := up.Kind()
		if addr := up.ShortURL(); addr != "" {
			chain += " " + addr
		}
		fmt.Fprintf(statusOut, "Proxyware 无界面模式，代理监听 %s · 上游 %s\nPAC：%s\n按 Ctrl+C 退出\n",
			proxy.ListenAddr(), chain, sysCfg.PACURL)
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		// A listener can die without any input. Poll the recorded Serve()
		// failure so a headless deployment exits loudly instead of silently
		// keeping a dead port with no traffic.
		if err := waitHeadless(ch, proxy.ServeError, 500*time.Millisecond); err != nil {
			fmt.Fprintf(os.Stderr, "代理监听异常退出：%v\n", err)
			os.Exit(1)
		}
		fmt.Fprintln(statusOut, "\n正在停止代理…")
		return
	}

	app, err := ui.NewApp(ui.AppOptions{
		Title:   "Proxyware",
		Width:   1280,
		Height:  800,
		Backend: bt,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "界面初始化失败（可用 -headless 无界面运行）：%v\n", err)
		os.Exit(1)
	}
	defer app.Destroy()

	ctl := panel.New(app, store, proxy)
	// The GUI file actions must target the same file the CLI auto-save writes;
	// otherwise "导入会话 JSON" would read a different log than the one being
	// persisted in the background.
	ctl.SetSessionFile(*sessionFile)
	ctl.SetAutoSaveEnabled(storeOpts.AutoSave)
	// The GUI's runtime MITM toggle must generate/load the same CA the CLI
	// -mitm path uses, or enabling decryption from the window would silently
	// create a second certificate the client was never told to trust.
	ctl.SetCADir(resolveCADir(*caDir))
	ctl.SetControlAPI(controlAddr)
	app.SetOnLayout(ctl.Layout)

	if !*noSelftest {
		go func() {
			time.Sleep(350 * time.Millisecond)
			ctl.RunSelfTest()
		}()
	}

	fmt.Fprintf(statusOut, "Proxyware 已启动，代理监听 %s\n", proxy.ListenAddr())
	fmt.Fprintf(statusOut, "把客户端代理设为该地址即可抓包；PAC：%s\n", sysCfg.PACURL)
	if proxy.MITMEnabled() {
		fmt.Fprintln(statusOut, "HTTPS 解密已启用；未匹配的 CONNECT 仍以隧道透传。")
	} else {
		fmt.Fprintln(statusOut, "HTTPS 走 CONNECT 隧道（加 -mitm 可开启解密）。")
	}
	if err := app.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "运行出错：%v\n", err)
		os.Exit(1)
	}
}

// printSystemProxyGuide resolves the PAC/configuration instructions from the
// configured listen address. It is deliberately side-effect free: no socket,
// no CA file, no windowing backend.
func printSystemProxyGuide(addr string) error {
	cfg, err := capture.SystemProxyConfigFromAddr(addr)
	if err != nil {
		return err
	}
	fmt.Fprint(statusOut, capture.SystemProxyGuide(cfg))
	return nil
}

// waitHeadless blocks until the operator interrupts the process or the proxy
// reports an unexpected Serve() exit. Returning an error lets main print the
// cause and exit non-zero, which matters for supervised deployments: a dead
// listener emits no signal and no traffic, so without polling the process
// would appear healthy forever. The dependencies are injected so the exit
// paths can be tested without starting a GUI or a real listener.
func waitHeadless(interrupt <-chan os.Signal, readServeError func() error, interval time.Duration) error {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-interrupt:
			return nil
		case <-tick.C:
			if err := readServeError(); err != nil {
				return err
			}
		}
	}
}

func parseBackend(name string) (ui.BackendType, error) {
	switch name {
	case "auto":
		// On macOS the auto path prefers Vulkan/MoltenVK; Metal is the backend
		// this project is verified against, so prefer it there.
		if runtime.GOOS == "darwin" {
			return ui.BackendMetal, nil
		}
		return ui.BackendAuto, nil
	case "metal":
		return ui.BackendMetal, nil
	case "vulkan":
		return ui.BackendVulkan, nil
	case "gl":
		return ui.BackendOpenGL, nil
	default:
		return ui.BackendAuto, fmt.Errorf("未知后端 %q（可选 auto / metal / vulkan / gl）", name)
	}
}

// proxyOptions is the headless/GUI-independent wiring of the capture kernel.
// Keeping it separate makes every new kernel feature testable without a GUI.
type proxyOptions struct {
	InsecureUpstream bool
	// UpstreamURL / UpstreamBypass configure an external proxy chain. An
	// empty URL leaves whatever -import-config installed untouched.
	UpstreamURL    string
	UpstreamBypass string
	// ClientCerts is a JSON array of mTLS host/path pairs.
	ClientCerts string
	// WSInjects is a JSON array of declarative frame injection rules.
	WSInjects       string
	RulesFile       string
	BreakpointsFile string
	// ScriptsFile / MocksFile enable persistence for the JS rule engine and
	// the declarative mock set, the same way -rules does for RuleSet.
	ScriptsFile  string
	MocksFile    string
	BreakTimeout time.Duration
	SpoolDir     string
	MITM         bool
	CADir        string
	MITMHosts    string
	MITMBypass   string
	// One-click network tools, applied to both halves of every exchange.
	NoCaching    bool
	BlockCookies bool
	// Network-condition simulation: a preset, optionally overridden by an
	// explicit latency / bandwidth for scripted diagnostics.
	ThrottlePreset  string
	ThrottleLatency time.Duration
	ThrottleRate    int
	// TUN global capture. Only the flags the operator actually set override
	// the platform defaults / a config set imported with -import-config.
	TUN             bool
	TUNName         string
	TUNAddress      string
	TUNMTU          int
	TUNRoutes       string
	TUNDNS          string
	TUNExclude      string
	TUNInterface    string
	TUNInbound      string
	TUNOutbound     string
	TUNUDP          string
	TUNUDPResolvers string
}

// tunFlagSet is the raw flag subset shared by -tun-guide and configureProxy,
// so the printed commands always describe the config that would be applied.
type tunFlagSet struct {
	Name, Address        string
	MTU                  int
	Routes, DNS, Exclude string
	Interface            string
	Inbound, Outbound    string
	UDP, UDPResolvers    string
}

// tunConfigFromFlags builds a TUNConfig from CLI text. Rules are JSON arrays
// so hosts/ports stay structured instead of inventing another mini-language.
func tunConfigFromFlags(base capture.TUNConfig, enabled bool, f tunFlagSet) (capture.TUNConfig, error) {
	if f.Name != "" {
		base.Name = f.Name
	}
	if f.Address != "" {
		base.Address = f.Address
	}
	if f.MTU > 0 {
		base.MTU = f.MTU
	}
	if f.Routes != "" {
		base.Routes = splitList(f.Routes)
	}
	if f.DNS != "" {
		base.DNS = splitList(f.DNS)
	}
	if f.Exclude != "" {
		base.Exclude = splitList(f.Exclude)
	}
	if f.Interface != "" {
		base.Interface = f.Interface
	}
	inbound, err := parseTUNRuleFlags(f.Inbound)
	if err != nil {
		return base, fmt.Errorf("进站规则无效: %w", err)
	}
	if inbound != nil {
		base.Inbound = inbound
	}
	outbound, err := parseTUNRuleFlags(f.Outbound)
	if err != nil {
		return base, fmt.Errorf("出站规则无效: %w", err)
	}
	if outbound != nil {
		base.Outbound = outbound
	}
	if f.UDP != "" {
		var udp capture.TUNUDPConfig
		if err := json.Unmarshal([]byte(f.UDP), &udp); err != nil {
			return base, fmt.Errorf("UDP 配置无效: %w", err)
		}
		base.UDP = &udp
	}
	if f.UDPResolvers != "" {
		if base.UDP == nil {
			base.UDP = &capture.TUNUDPConfig{Enabled: true}
		}
		base.UDP.Resolvers = splitList(f.UDPResolvers)
	}
	base.Enabled = enabled
	return base, nil
}

func parseTUNRuleFlags(raw string) ([]capture.TUNRule, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var rules []capture.TUNRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, err
	}
	return rules, nil
}

func tunFlagsFromOptions(o proxyOptions) tunFlagSet {
	return tunFlagSet{
		Name: o.TUNName, Address: o.TUNAddress, MTU: o.TUNMTU,
		Routes: o.TUNRoutes, DNS: o.TUNDNS, Exclude: o.TUNExclude,
		Interface: o.TUNInterface, Inbound: o.TUNInbound, Outbound: o.TUNOutbound,
		UDP: o.TUNUDP, UDPResolvers: o.TUNUDPResolvers,
	}
}

func configureProxy(p *capture.Proxy, o proxyOptions) error {
	if o.InsecureUpstream {
		if err := p.SetInsecureUpstream(true); err != nil {
			return err
		}
	}
	if o.UpstreamURL != "" {
		if err := p.SetUpstream(capture.UpstreamConfig{
			Enabled: true,
			URL:     o.UpstreamURL,
			Bypass:  splitList(o.UpstreamBypass),
		}); err != nil {
			return fmt.Errorf("设置上游代理失败: %w", err)
		}
	}
	if o.ClientCerts != "" {
		var rules []capture.ClientCertRule
		if err := json.Unmarshal([]byte(o.ClientCerts), &rules); err != nil {
			return fmt.Errorf("解析 -client-certs 失败: %w", err)
		}
		if err := p.SetClientCerts(rules); err != nil {
			return fmt.Errorf("设置客户端证书失败: %w", err)
		}
	}
	if o.WSInjects != "" {
		var rules []capture.WSFrameRule
		if err := json.Unmarshal([]byte(o.WSInjects), &rules); err != nil {
			return fmt.Errorf("解析 -ws-inject 失败: %w", err)
		}
		if err := p.SetWSFrameRules(rules); err != nil {
			return fmt.Errorf("设置 WS 注入规则失败: %w", err)
		}
	}
	if o.RulesFile != "" {
		if err := p.Rules.SetPath(o.RulesFile); err != nil {
			return fmt.Errorf("加载规则失败: %w", err)
		}
	}
	if o.BreakpointsFile != "" {
		if err := p.Breakpoints.SetPath(o.BreakpointsFile); err != nil {
			return fmt.Errorf("加载断点失败: %w", err)
		}
	}
	if o.ScriptsFile != "" {
		if err := p.Scripts.SetPath(o.ScriptsFile); err != nil {
			return fmt.Errorf("加载 JS 脚本失败: %w", err)
		}
	}
	if o.MocksFile != "" {
		if err := p.Mocks.SetPath(o.MocksFile); err != nil {
			return fmt.Errorf("加载 Mock 规则失败: %w", err)
		}
	}
	// Zero means "caller did not specify", so the kernel default (30s) stays.
	// SetTimeout itself normalises non-positive values back to that default.
	if o.BreakTimeout > 0 {
		p.Breakpoints.SetTimeout(o.BreakTimeout)
	}
	if o.SpoolDir != "" {
		if err := p.SetSpoolDir(o.SpoolDir); err != nil {
			return err
		}
	}
	if o.MITM {
		dir := o.CADir
		if dir == "" {
			dir = defaultCADir()
		}
		if err := p.EnableMITM(dir); err != nil {
			return fmt.Errorf("启用 HTTPS 解密失败: %w", err)
		}
		p.SetMITMHosts(splitList(o.MITMHosts), splitList(o.MITMBypass))
		fmt.Fprintln(statusOut, p.CA().InstallGuide())
	}
	if o.NoCaching {
		p.SetNoCaching(true)
	}
	if o.BlockCookies {
		p.SetBlockCookies(true)
	}
	// Explicit values override the named preset, so "-throttle 3g
	// -throttle-latency 1000" is a valid custom profile.
	if o.ThrottlePreset != "" || o.ThrottleLatency > 0 || o.ThrottleRate > 0 {
		name := o.ThrottlePreset
		if name == "" {
			name = "off"
		}
		t, err := capture.ParseThrottlePreset(name)
		if err != nil {
			return err
		}
		if o.ThrottleLatency > 0 {
			t.Latency = o.ThrottleLatency
		}
		if o.ThrottleRate > 0 {
			t.BytesPerSecond = o.ThrottleRate
		}
		if err := p.SetThrottle(t); err != nil {
			return err
		}
	}
	if o.TUN || o.TUNName != "" || o.TUNAddress != "" || o.TUNMTU > 0 ||
		o.TUNRoutes != "" || o.TUNDNS != "" || o.TUNExclude != "" ||
		o.TUNInterface != "" || o.TUNInbound != "" || o.TUNOutbound != "" ||
		o.TUNUDP != "" || o.TUNUDPResolvers != "" {
		// Keep an imported (possibly disabled) config as the base: replacing
		// it with platform defaults would silently drop its exclusions,
		// interface and rule lists when a single flag is used to override it.
		base := p.TUN().Normalised()
		cfg, err := tunConfigFromFlags(base, o.TUN || base.Enabled, tunFlagsFromOptions(o))
		if err != nil {
			return fmt.Errorf("设置 TUN 失败: %w", err)
		}
		if err := p.SetTUN(cfg); err != nil {
			return fmt.Errorf("设置 TUN 失败: %w", err)
		}
	}
	return nil
}

// sendWSFrameFlag parses "id:direction:payload". The payload may contain
// colons, so only the first two separators are significant.
func sendWSFrameFlag(p *capture.Proxy, raw string) error {
	parts := strings.SplitN(raw, ":", 3)
	if len(parts) != 3 {
		return fmt.Errorf("格式应为 会话ID:方向:内容")
	}
	id, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return fmt.Errorf("会话 ID 无效: %w", err)
	}
	if err := p.InjectWSFrame(id, parts[1], parts[2]); err != nil {
		return err
	}
	fmt.Fprintf(statusOut, "已提交 WS 帧注入到 #%d\n", id)
	return nil
}

func defaultCADir() string {
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "proxyware", "ca")
	}
	return ".proxyware-ca"
}

func resolveCADir(flagValue string) string {
	if strings.TrimSpace(flagValue) != "" {
		return flagValue
	}
	return defaultCADir()
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// storeOptions wires the second-layer persistence features into startup.
// Keeping the wiring in its own function makes the flags testable without
// launching a GUI or binding a proxy port.
type storeOptions struct {
	MaxSessions int
	AutoSave    bool
	Import      string
	SessionFile string
}

func applyStoreOptions(store *capture.Store, opts storeOptions) error {
	if opts.MaxSessions > 0 {
		store.SetMaxSessions(opts.MaxSessions)
	}
	if opts.Import != "" {
		n, err := store.ImportJSON(opts.Import)
		if err != nil {
			return fmt.Errorf("导入 %s 失败: %w", opts.Import, err)
		}
		fmt.Fprintf(statusOut, "已导入 %d 条会话（%s）\n", n, opts.Import)
	}
	if opts.AutoSave {
		path := opts.SessionFile
		if path == "" {
			path = panel.DefaultSessionFile
		}
		if err := store.EnableAutoSave(path); err != nil {
			return fmt.Errorf("开启自动保存失败: %w", err)
		}
		fmt.Fprintf(statusOut, "自动保存已开启：%s\n", path)
	}
	return nil
}

// replayOptions carries the CLI form of "specify a request": pick a captured
// session by #ID, then optionally override any part of the request.
type replayOptions struct {
	ID     int
	Method string
	URL    string
	Body   string
	// Advanced Repeat: the CLI form of the GUI's 次数 / 间隔 / 并发 row.
	ReplayCount       int
	ReplayInterval    int // milliseconds
	ReplayConcurrency int
	// Compose: the headless counterpart of the GUI's 新建 button.
	ComposeURL     string
	ComposeMethod  string
	ComposeBody    string
	ComposeHeaders string
	Pin            int
	Unpin          int
	FilterPreset   string
	ReportCSV      string
	ReportMD       string
	// Headless session queries: the same kernel APIs the GUI uses, exposed to
	// scripts and CI without a windowing backend.
	Filter          string
	Diff            string
	DeleteMatching  string
	FlushAutoSave   bool
	Timing          bool
	Snippet         string
	SnippetID       int
	ShowProxyStatus bool
	// Postman document generation from the captured sessions.
	Postman         string
	PostmanHost     string
	PostmanRawPaths bool
	PostmanStatic   bool
	PostmanExamples int
}

// printProxyStatus is the headless counterpart of the GUI's working-status
// row. ProbeUpstream is bounded to 2s, so -proxy-status never hangs a CI job.
func printProxyStatus(p *capture.Proxy) {
	_ = p.ProbeUpstream()
	s := p.Status()
	fmt.Fprintf(statusOut, "代理状态：%s · %s\n", s.StateLabel(), s.Addr)
	upstream := s.Upstream.Kind()
	if addr := s.Upstream.ShortURL(); addr != "" {
		upstream += " " + addr
	}
	// The probe only checks TCP reachability; say so explicitly so a
	// reachable-but-misconfigured chain is not read as fully verified.
	// A direct chain has nothing to probe, so avoid printing "直连 · 直连".
	if s.Upstream.Enabled && s.Upstream.URL != "" {
		fmt.Fprintf(statusOut, "上游链路：%s · %s（TCP 探测）\n", upstream, s.UpstreamState)
	} else {
		fmt.Fprintf(statusOut, "上游链路：%s\n", upstream)
	}
	if s.UpstreamError != "" {
		fmt.Fprintf(statusOut, "上游异常：%s\n", s.UpstreamError)
	}
	if n := len(s.Upstream.Bypass); n > 0 {
		fmt.Fprintf(statusOut, "上游绕过：%d 个主机\n", n)
	}
	fmt.Fprintf(statusOut, "PAC 服务：%s\n", map[bool]string{true: "已开启", false: "未开启"}[s.PAC])
	onboard := p.OnboardingInfo()
	fmt.Fprintf(statusOut, "设备接入：%s · CA %s\n", onboard.GuideURL,
		map[bool]string{true: "可下载", false: "未启用解密"}[onboard.MITMEnabled])
	fmt.Fprintf(statusOut, "客户端证书：%d 个 mTLS 主机规则 · 命中 %d 次\n", s.ClientCerts, s.ClientCertsMatched)
	fmt.Fprintf(statusOut, "WebSocket 帧注入规则：%d 条\n", s.WSFrameRules)
	// TUN is optional: print its state, the device name and packet counters
	// without probing or opening anything in -check mode.
	rt := p.TUNStatus()
	if s.TUN.Enabled {
		fmt.Fprintf(statusOut, "TUN 模式：%s · %s\n", capture.TUNStatusLabel(rt), s.TUN.Address)
	} else {
		fmt.Fprintf(statusOut, "TUN 模式：%s\n", capture.TUNStatusLabel(rt))
	}
	if rt.Name != "" {
		fmt.Fprintf(statusOut, "TUN 设备：%s\n", rt.Name)
	}
	fmt.Fprintf(statusOut, "TUN 计数：收 %d 包 / 发 %d 包 · 连接 %d · 丢弃 %d\n",
		s.TUNStats.PacketsIn, s.TUNStats.PacketsOut, s.TUNStats.Connections, s.TUNStats.Dropped)
	fmt.Fprintf(statusOut, "TUN UDP：收 %d / 发 %d · DNS %d · 丢弃 %d · QUIC 阻断 %d\n",
		s.TUNStats.UDPPacketsIn, s.TUNStats.UDPPacketsOut, s.TUNStats.DNSQueries,
		s.TUNStats.UDPDropped, s.TUNStats.QUICBlocked)
	if s.TUN.Enabled {
		egress := s.TUNEgress
		if egress == "" {
			egress = "未探测到"
		}
		fmt.Fprintf(statusOut, "TUN 出站防护：物理出口 %s · 排除 %d · 进站规则 %d · 出站规则 %d\n",
			egress, len(s.TUN.Exclude), s.TUNInboundRules, s.TUNOutboundRules)
		fmt.Fprintf(statusOut, "TUN 规则命中：进站 %d · 出站 direct %d / block %d\n",
			s.TUNRuleHits, s.TUNRuleDirects, s.TUNRuleBlocks)
	}
	if s.TUNError != "" {
		fmt.Fprintf(statusOut, "TUN 异常：%s\n", s.TUNError)
	}
	if !capture.TUNSupported() {
		fmt.Fprintln(statusOut, "TUN 提示：当前平台需要第三方驱动，本程序不自动安装")
	}
	if s.TUN.Enabled && !rt.Running {
		if err := p.ProbeTUN(); err != nil {
			fmt.Fprintf(statusOut, "TUN 未启动原因：%v\n", err)
		}
	}
	if s.ServeError != "" {
		fmt.Fprintf(statusOut, "监听异常：%s\n", s.ServeError)
	}
	if cp := controlPlane.Load(); cp != nil {
		fmt.Fprintf(statusOut, "控制 API：%d 项能力 · 调用 %d 次（写 %d / 失败 %d / 拒绝 %d）· MCP %s\n",
			len(cp.caps), cp.calls.Load(), cp.writes.Load(), cp.errors.Load(), cp.rejected.Load(),
			map[bool]string{true: "已启用", false: "未启用"}[cp.mcpEnabled])
	}
}

func runCheck(store *capture.Store, proxy *capture.Proxy, opts replayOptions) int {
	if opts.ShowProxyStatus {
		printProxyStatus(proxy)
	}
	if err := proxy.SelfTest(); err != nil {
		fmt.Fprintf(os.Stderr, "自测失败：%v\n", err)
		return 1
	}
	// A saved filter preset resolves to the same structured query the GUI
	// cycle button applies, so headless and GUI deployments stay aligned.
	if opts.FilterPreset != "" {
		query, ok := proxy.FilterPreset(opts.FilterPreset)
		if !ok {
			fmt.Fprintf(os.Stderr, "找不到筛选预设 %q\n", opts.FilterPreset)
			return 1
		}
		fmt.Fprintf(statusOut, "筛选预设 %q → %s\n", opts.FilterPreset, query)
		opts.Filter = query
	}
	// Mutations come before the snapshot so -filter / -report see the same
	// state the operator asked for in this invocation.
	for _, change := range []struct {
		id int
		on bool
	}{{opts.Pin, true}, {opts.Unpin, false}} {
		if change.id <= 0 {
			continue
		}
		if !store.SetPinned(change.id, change.on) {
			fmt.Fprintf(os.Stderr, "找不到会话 #%d\n", change.id)
			return 1
		}
		verb := "已置顶"
		if !change.on {
			verb = "已取消置顶"
		}
		fmt.Fprintf(statusOut, "%s #%d\n", verb, change.id)
	}
	records := store.Snapshot()
	fmt.Fprintf(statusOut, "代理 %s 抓取到 %d 条会话：\n", proxy.ListenAddr(), len(records))
	if t := proxy.Throttle(); t.Enabled() {
		fmt.Fprintf(statusOut, "网络节流：%s\n", t.Label())
	}
	if tools := proxy.Tools(); len(tools) > 0 {
		fmt.Fprintf(statusOut, "网络工具：%s\n", strings.Join(tools, " · "))
	}
	if scripts := proxy.Scripts.List(); len(scripts) > 0 {
		st := proxy.Scripts.Stats()
		fmt.Fprintf(statusOut, "JS 脚本：%d 条 · 运行 %d 次 · 错误 %d · mock %d\n",
			len(scripts), st.Runs, st.Errors, st.Mocks)
	}
	if mocks := proxy.Mocks.List(); len(mocks) > 0 {
		fmt.Fprintf(statusOut, "Mock 规则：%d 条 · 命中 %d 次\n", len(mocks), proxy.Mocks.Hits())
	}
	for _, r := range records {
		fmt.Fprintf(statusOut, "  #%-2d %-7s %-42s %-10s %-9s %s\n",
			r.ID, r.Method, truncate(r.Target(), 42), r.StatusLabel(),
			r.SizeLabel(), r.DurationLabel())
	}
	// SelfTest produces 7 sessions, but -max-sessions legitimately retains
	// fewer. The smoke test only needs to prove the pipeline produced exactly
	// as many as the configured cap allows.
	minRecords := 6
	if cap := store.MaxSessions(); cap > 0 && cap < minRecords {
		minRecords = cap
	}
	if len(records) < minRecords {
		fmt.Fprintf(os.Stderr, "错误：抓包数量不足（得到 %d，至少需要 %d），代理链路可能不完整\n",
			len(records), minRecords)
		return 1
	}
	if opts.Timing {
		fmt.Fprint(statusOut, timingTable(records))
	}
	if opts.Snippet != "" {
		text, err := requestSnippet(store, records, opts.Snippet, opts.SnippetID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "错误：%v\n", err)
			return 1
		}
		fmt.Fprint(statusOut, text)
	}
	if opts.Filter != "" {
		if code := printFilteredSessions(records, opts.Filter); code != 0 {
			return code
		}
	}
	if opts.Diff != "" {
		if code := printSessionDiff(store, opts.Diff); code != 0 {
			return code
		}
	}
	if opts.ID > 0 {
		if err := replayFromCLI(store, proxy, opts); err != nil {
			fmt.Fprintf(os.Stderr, "回放 #%d 失败：%v\n", opts.ID, err)
			return 1
		}
	}
	if opts.ComposeURL != "" {
		if err := composeFromCLI(proxy, opts); err != nil {
			fmt.Fprintf(os.Stderr, "构造请求失败：%v\n", err)
			return 1
		}
	}
	if opts.ReportCSV != "" {
		if _, err := store.ExportCSV(opts.ReportCSV); err != nil {
			fmt.Fprintf(os.Stderr, "导出 CSV 失败：%v\n", err)
			return 1
		}
		fmt.Fprintf(statusOut, "已导出 CSV：%s\n", opts.ReportCSV)
	}
	if opts.ReportMD != "" {
		if _, err := store.ExportMarkdown(opts.ReportMD); err != nil {
			fmt.Fprintf(os.Stderr, "导出报告失败：%v\n", err)
			return 1
		}
		fmt.Fprintf(statusOut, "已导出报告：%s\n", opts.ReportMD)
	}
	if opts.Postman != "" {
		st, err := store.ExportPostman(opts.Postman, capture.PostmanOptions{
			Host: opts.PostmanHost, RawPaths: opts.PostmanRawPaths,
			IncludeStatic: opts.PostmanStatic, MaxExamples: opts.PostmanExamples,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "导出 Postman 集合失败：%v\n", err)
			return 1
		}
		fmt.Fprintf(statusOut, "已导出 Postman 集合：%s（%d 个接口 / %d 个分组 / %d 个响应示例 / 跳过 %d 条）\n",
			opts.Postman, st.Items, st.Folders, st.Examples, st.Skipped)
	}
	if opts.DeleteMatching != "" {
		n := store.DeleteMatching(capture.ParseFilter(opts.DeleteMatching))
		fmt.Fprintf(statusOut, "按 %q 删除了 %d 条会话（剩余 %d）\n", opts.DeleteMatching, n, store.Len())
	}
	if opts.FlushAutoSave {
		if err := store.FlushAutoSave(); err != nil {
			fmt.Fprintf(os.Stderr, "立即保存失败：%v\n", err)
			return 1
		}
		fmt.Fprintf(statusOut, "自动保存已写出：%s（累计 %d 次）\n",
			store.AutoSavePath(), store.AutoSaveWrites())
	}
	return 0
}

// requestSnippet is the headless twin of the GUI code view. Both call
// Record.Snippet, so a language added to the kernel is available everywhere.
func requestSnippet(store *capture.Store, records []capture.Record, lang string, id int) (string, error) {
	kind, err := capture.ParseSnippetKind(lang)
	if err != nil {
		return "", err
	}
	var rec *capture.Record
	if id > 0 {
		r, ok := store.Get(id)
		if !ok {
			return "", fmt.Errorf("找不到会话 #%d", id)
		}
		rec = &r
	} else {
		for i := len(records) - 1; i >= 0; i-- {
			if !records[i].Tunnel && records[i].Status != "..." {
				rec = &records[i]
				break
			}
		}
	}
	if rec == nil {
		return "", fmt.Errorf("没有可生成代码的会话")
	}
	code, err := rec.Snippet(kind)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("# #%d %s\n%s\n", rec.ID, kind.Label(), code), nil
}

// timingTable renders the real httptrace phases for headless diagnostics.
// Sessions without a trace (tunnels, rule responses) are marked explicitly.
func timingTable(records []capture.Record) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-4s %-9s %-9s %-9s %-9s %-9s %-9s %s\n",
		"#", "DNS", "TCP", "TLS", "发送", "等待", "接收", "首字节")
	for i := range records {
		r := &records[i]
		t := r.Timing
		if t == nil {
			fmt.Fprintf(&b, "%-4d %s\n", r.ID, "无分阶段耗时（隧道 / 本地规则响应 / 旧导入）")
			continue
		}
		fmt.Fprintf(&b, "%-4d %-9.1f %-9.1f %-9.1f %-9.1f %-9.1f %-9.1f %.1f ms%s\n",
			r.ID, t.DNS, t.Connect, t.TLS, t.Send, t.Wait, t.Receive, t.TTFB(),
			map[bool]string{true: "  (复用连接)"}[t.Reused])
	}
	return b.String()
}

// printFilteredSessions uses FilterRecords for the result set and checks every
// row against Record.Matches: the two query entry points must never disagree.
func printFilteredSessions(records []capture.Record, query string) int {
	matched := capture.FilterRecords(records, query)
	fmt.Fprintf(statusOut, "筛选 %q 命中 %d / %d 条：\n", query, len(matched), len(records))
	for i := range matched {
		r := &matched[i]
		if !r.Matches(query) {
			fmt.Fprintf(os.Stderr, "错误：FilterRecords 与 Record.Matches 对 #%d 的判断不一致\n", r.ID)
			return 1
		}
		fmt.Fprintf(statusOut, "  #%-2d %-7s %-42s %-10s %-9s %s\n",
			r.ID, r.Method, truncate(r.Target(), 42), r.StatusLabel(),
			r.SizeLabel(), r.DurationLabel())
	}
	return 0
}

// printSessionDiff renders the kernel's structural diff as plain text so a
// headless run can compare a replay with its source session.
func printSessionDiff(store *capture.Store, spec string) int {
	parts := strings.Split(spec, ",")
	if len(parts) != 2 {
		fmt.Fprintln(os.Stderr, "错误：-diff 需要两个 #ID，格式如 1,2")
		return 1
	}
	var ids [2]int
	for i, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "#")))
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "错误：-diff 的 #ID 无效：%q\n", part)
			return 1
		}
		ids[i] = n
	}
	a, ok := store.Get(ids[0])
	if !ok {
		fmt.Fprintf(os.Stderr, "错误：找不到会话 #%d\n", ids[0])
		return 1
	}
	b, ok := store.Get(ids[1])
	if !ok {
		fmt.Fprintf(os.Stderr, "错误：找不到会话 #%d\n", ids[1])
		return 1
	}
	fmt.Fprint(statusOut, capture.DiffText(a, b))
	return 0
}

// replayFromCLI replays one specified session in headless mode. SelfTest
// shuts its throwaway origin down on return, so unless -replay-url names a
// live server we stand up a small echo origin for the replay and keep the
// captured path. Everything else (method, headers, body, provenance) comes
// from the specified session or the CLI overrides.
// composeFromCLI sends a request that never existed in the capture log. It
// shares ReplayCustom with the GUI's 新建 button, so validation, the body
// preview cap and session provenance all behave identically in both modes.
func composeFromCLI(proxy *capture.Proxy, opts replayOptions) error {
	method := strings.TrimSpace(opts.ComposeMethod)
	if method == "" {
		method = "GET"
	}
	spec := capture.ReplaySpec{
		Method: method, URL: strings.TrimSpace(opts.ComposeURL),
		Body: []byte(opts.ComposeBody),
	}
	for i, raw := range strings.Split(opts.ComposeHeaders, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return fmt.Errorf("请求头第 %d 行不是 Key: Value 格式", i+1)
		}
		spec.Headers = append(spec.Headers, capture.Header{
			Key:   strings.TrimSpace(line[:idx]),
			Value: strings.TrimSpace(line[idx+1:]),
		})
	}
	id, err := proxy.ReplayCustom(spec)
	if err != nil {
		return err
	}
	fmt.Fprintf(statusOut, "已构造请求并生成会话 #%d（%s %s）\n", id,
		strings.ToUpper(method), spec.URL)
	return nil
}

func replayFromCLI(store *capture.Store, proxy *capture.Proxy, opts replayOptions) error {
	rec, ok := store.Get(opts.ID)
	if !ok {
		return fmt.Errorf("找不到会话 #%d", opts.ID)
	}
	if rec.Tunnel {
		return fmt.Errorf("未解密的 CONNECT 隧道会话无法回放（可加 -mitm 抓到明文后再回放）")
	}
	spec := capture.ReplaySpecFromRecord(rec, rec.RawBody(true))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("启动回显源站失败: %w", err)
	}
	echo := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s %s", r.Method, r.URL.RequestURI(),
			r.Header.Get("X-Specified"), string(body))
	})}
	go func() { _ = echo.Serve(ln) }()
	defer echo.Close()

	target := "http://" + ln.Addr().String() + rec.Path
	if opts.URL != "" {
		target = opts.URL
		// ReplaySpecFromRecord carries the captured Host header. When the URL
		// is overridden, keeping it would send the new origin an old Host;
		// let net/http derive Host from the new URL instead.
		spec.Host = ""
	}
	spec.URL = target
	if opts.Method != "" {
		spec.Method = opts.Method
	}
	if opts.Body != "" {
		spec.Body = []byte(opts.Body)
	}

	fmt.Fprintf(statusOut, "回放 #%d → %s %s", opts.ID, strings.ToUpper(spec.Method), target)
	if opts.URL == "" {
		fmt.Fprint(statusOut, "（自测源站已关闭，改用本地回显源站）")
	}
	fmt.Fprintln(statusOut)

	batch := capture.ReplayBatchOptions{
		Count:       opts.ReplayCount,
		Interval:    time.Duration(opts.ReplayInterval) * time.Millisecond,
		Concurrency: opts.ReplayConcurrency,
	}
	if err := batch.Normalise(); err != nil {
		return err
	}
	if batch.Count > 1 {
		fmt.Fprintf(statusOut, "  高级重复：%d 次 · 间隔 %dms · 并发 %d\n",
			batch.Count, batch.Interval/time.Millisecond, batch.Concurrency)
		ids, err := proxy.ReplayBatch(spec, batch)
		var bad int
		for _, id := range ids {
			out, ok := store.Get(id)
			if !ok {
				continue
			}
			fmt.Fprintf(statusOut, "  #%-2d %-7s %-42s %-10s %-9s %s\n",
				out.ID, out.Method, truncate(out.Target(), 42), out.StatusLabel(),
				out.SizeLabel(), out.DurationLabel())
			if out.Status != "200" {
				bad++
			}
		}
		if err != nil {
			return fmt.Errorf("高级重复中有 %d 次失败：%w", bad, err)
		}
		if bad > 0 {
			return fmt.Errorf("高级重复中有 %d 次响应异常", bad)
		}
		if len(ids) != batch.Count {
			return fmt.Errorf("高级重复只生成了 %d/%d 条会话", len(ids), batch.Count)
		}
		return nil
	}

	id, err := proxy.ReplayCustom(spec)
	if err != nil {
		return err
	}
	out, _ := store.Get(id)
	fmt.Fprintf(statusOut, "  #%-2d %-7s %-42s %-10s %-9s %s\n",
		out.ID, out.Method, truncate(out.Target(), 42), out.StatusLabel(),
		out.SizeLabel(), out.DurationLabel())
	if out.Status != "200" {
		return fmt.Errorf("回放响应异常：%s %s", out.Status, out.Err)
	}
	fmt.Fprintf(statusOut, "  回放来源 #%d，响应：%s\n", out.ReplayOf, truncate(out.RespBody, 100))
	return nil
}

// truncate clips on rune boundaries so a UTF-8 path never ends in a broken
// character in the terminal output.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
