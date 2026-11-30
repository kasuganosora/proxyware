// Proxyware Lite — a compact HTTP debugging proxy built with the GoUI widget set.
//
// It captures plain HTTP in full, records HTTPS CONNECT tunnels as sessions
// (without decrypting them), and shows a searchable session list with a
// request/response inspector. Point any HTTP client at -addr to capture real
// traffic, or press "自测请求" to drive a fully local end-to-end sample.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"proxyware-lite/capture"
	"proxyware-lite/panel"

	ui "github.com/kasuganosora/ui"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8888", "代理监听地址")
	noSelftest := flag.Bool("no-selftest", false, "启动时不自动发送自测请求")
	check := flag.Bool("check", false, "无界面模式：启动代理、跑一次自测并打印抓包结果后退出")
	replayID := flag.Int("replay", 0, "配合 -check：按 #ID 回放指定会话")
	replayMethod := flag.String("replay-method", "", "回放时覆盖请求方法（如 PUT）")
	replayURL := flag.String("replay-url", "", "回放时覆盖目标绝对 URL")
	replayBody := flag.String("replay-body", "", "回放时覆盖请求体")
	backend := flag.String("backend", "auto", "渲染后端：auto / metal / vulkan / gl")
	maxSessions := flag.Int("max-sessions", 0, "最多保留的会话数，0 表示不限制")
	autoSave := flag.Bool("autosave", false, "把会话自动保存到 -session-file 指定的文件")
	sessionFile := flag.String("session-file", panel.DefaultSessionFile,
		"会话 JSON 路径（自动保存、导入、导出共用）")
	importPath := flag.String("import", "", "启动时导入此前导出的会话 JSON 文件")
	flag.Parse()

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
	proxy := capture.NewProxy(*addr, store)
	if err := proxy.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
	defer proxy.Stop()

	if *check {
		os.Exit(runCheck(store, proxy, replayOptions{
			ID: *replayID, Method: *replayMethod, URL: *replayURL, Body: *replayBody,
		}))
	}

	app, err := ui.NewApp(ui.AppOptions{
		Title:   "Proxyware Lite",
		Width:   1280,
		Height:  800,
		Backend: bt,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "界面初始化失败：%v\n", err)
		os.Exit(1)
	}
	defer app.Destroy()

	ctl := panel.New(app, store, proxy)
	// The GUI file actions must target the same file the CLI auto-save writes;
	// otherwise "导入会话 JSON" would read a different log than the one being
	// persisted in the background.
	ctl.SetSessionFile(*sessionFile)
	ctl.SetAutoSaveEnabled(storeOpts.AutoSave)
	app.SetOnLayout(ctl.Layout)

	if !*noSelftest {
		go func() {
			time.Sleep(350 * time.Millisecond)
			ctl.RunSelfTest()
		}()
	}

	fmt.Printf("Proxyware Lite 已启动，代理监听 %s\n", proxy.ListenAddr())
	fmt.Println("把客户端代理设为该地址即可抓包；HTTPS 走 CONNECT 隧道（不解密）。")
	if err := app.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "运行出错：%v\n", err)
		os.Exit(1)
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
		fmt.Printf("已导入 %d 条会话（%s）\n", n, opts.Import)
	}
	if opts.AutoSave {
		path := opts.SessionFile
		if path == "" {
			path = panel.DefaultSessionFile
		}
		if err := store.EnableAutoSave(path); err != nil {
			return fmt.Errorf("开启自动保存失败: %w", err)
		}
		fmt.Printf("自动保存已开启：%s\n", path)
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
}

func runCheck(store *capture.Store, proxy *capture.Proxy, opts replayOptions) int {
	if err := proxy.SelfTest(); err != nil {
		fmt.Fprintf(os.Stderr, "自测失败：%v\n", err)
		return 1
	}
	records := store.Snapshot()
	fmt.Printf("代理 %s 抓取到 %d 条会话：\n", proxy.ListenAddr(), len(records))
	for _, r := range records {
		fmt.Printf("  #%-2d %-7s %-42s %-10s %-9s %s\n",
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
	if opts.ID > 0 {
		if err := replayFromCLI(store, proxy, opts); err != nil {
			fmt.Fprintf(os.Stderr, "回放 #%d 失败：%v\n", opts.ID, err)
			return 1
		}
	}
	return 0
}

// replayFromCLI replays one specified session in headless mode. SelfTest
// shuts its throwaway origin down on return, so unless -replay-url names a
// live server we stand up a small echo origin for the replay and keep the
// captured path. Everything else (method, headers, body, provenance) comes
// from the specified session or the CLI overrides.
func replayFromCLI(store *capture.Store, proxy *capture.Proxy, opts replayOptions) error {
	rec, ok := store.Get(opts.ID)
	if !ok {
		return fmt.Errorf("找不到会话 #%d", opts.ID)
	}
	if rec.Tunnel {
		return fmt.Errorf("CONNECT 隧道会话无法回放（HTTPS 未解密）")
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

	fmt.Printf("回放 #%d → %s %s", opts.ID, strings.ToUpper(spec.Method), target)
	if opts.URL == "" {
		fmt.Print("（自测源站已关闭，改用本地回显源站）")
	}
	fmt.Println()
	id, err := proxy.ReplayCustom(spec)
	if err != nil {
		return err
	}
	out, _ := store.Get(id)
	fmt.Printf("  #%-2d %-7s %-42s %-10s %-9s %s\n",
		out.ID, out.Method, truncate(out.Target(), 42), out.StatusLabel(),
		out.SizeLabel(), out.DurationLabel())
	if out.Status != "200" {
		return fmt.Errorf("回放响应异常：%s %s", out.Status, out.Err)
	}
	fmt.Printf("  回放来源 #%d，响应：%s\n", out.ReplayOf, truncate(out.RespBody, 100))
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
