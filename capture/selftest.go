package capture

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"
)

// SelfTest drives a handful of real requests through the proxy against a
// throwaway local origin. It needs no internet access and no browser proxy
// configuration, so the capture pipeline can be verified end to end.
func (p *Proxy) SelfTest() error {
	if !p.Running() {
		return fmt.Errorf("代理未启动")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Origin", "proxyware-lite-selftest")
		fmt.Fprint(w, `{"items":[{"id":1,"name":"user-a"},{"id":2,"name":"user-b"}],"total":2}`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid credentials"}`)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "慢请求完成 · proxyware lite")
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for i := 0; i < 800; i++ {
			fmt.Fprintf(w, "line-%03d payload-abcdefghijklmnopqrstuvwxyz\n", i)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "no route for %s", r.URL.Path)
	})

	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("启动本地源站失败: %w", err)
	}
	plain := &http.Server{Handler: mux}
	go func() { _ = plain.Serve(plainLn) }()
	defer plain.Close()

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"secure":true,"note":"CONNECT tunnel"}`)
	}))

	proxyURL, err := url.Parse("http://" + p.ListenAddr())
	if err != nil {
		tlsOrigin.Close()
		return fmt.Errorf("代理地址无效: %w", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			// The origin uses httptest's self-signed certificate. This client
			// only ever talks to the loopback origin above.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 12 * time.Second,
	}
	defer func() {
		client.CloseIdleConnections()
		tlsOrigin.Close()
	}()

	origin := "http://" + plainLn.Addr().String()
	var errs []string
	do := func(method, rawurl, body string) {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, rawurl, reader)
		if err != nil {
			errs = append(errs, err.Error())
			return
		}
		req.Header.Set("X-Proxyware-Selftest", "1")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s %s: %v", method, rawurl, err))
			return
		}
		// Reading to EOF is part of the test: a proxy that writes fewer bytes
		// than Content-Length shows up as an unexpected EOF here.
		n, copyErr := io.Copy(io.Discard, resp.Body)
		if copyErr != nil {
			errs = append(errs, fmt.Sprintf("%s %s: 响应体读取失败（已收到 %d 字节）: %v",
				method, rawurl, n, copyErr))
		}
		_ = resp.Body.Close()
		time.Sleep(40 * time.Millisecond)
	}

	do(http.MethodGet, origin+"/api/users?page=1&size=20", "")
	do(http.MethodPost, origin+"/api/login", `{"username":"user-a","password":"demo"}`)
	do(http.MethodGet, origin+"/health", "")
	do(http.MethodGet, origin+"/slow", "")
	do(http.MethodGet, origin+"/missing", "")
	do(http.MethodGet, origin+"/large", "")
	// HTTPS goes through the CONNECT tunnel; its payload stays encrypted.
	do(http.MethodGet, tlsOrigin.URL+"/api/secure", "")

	if len(errs) > 0 {
		return fmt.Errorf("自测有 %d 个请求失败: %s", len(errs), strings.Join(errs, "; "))
	}
	return nil
}
