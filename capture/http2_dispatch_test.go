package capture

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A silent TCP peer used to stall the whole accept loop for the entire h2
// preface timeout. Peeking must happen off the accept loop.
func TestIdleConnectionDoesNotBlockAcceptLoop(t *testing.T) {
	p, store := newLoopbackProxy(t)
	idle, err := net.DialTimeout("tcp", p.ListenAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()

	origin := "127.0.0.1:1" // refused upstream: the proxy itself replies 502
	start := time.Now()
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
		origin, origin)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("second connection was not served: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("second connection waited %s behind an idle peer", elapsed)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if recs := store.Snapshot(); len(recs) != 1 || recs[0].Status != "ERR" {
		t.Errorf("request was not recorded: %+v", recs)
	}
}

// Closing the listener must close peers that are still being peeked, instead
// of leaving them (and their goroutines) alive for the full timeout.
func TestDispatchListenerClosesPendingPeersOnClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := newH2DispatchListener(ln, NewProxy("127.0.0.1:0", NewStore()))
	peer, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	defer peer.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		n := len(l.pending)
		l.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.mu.Lock()
	n := len(l.pending)
	l.mu.Unlock()
	if n != 1 {
		t.Fatalf("pending peers = %d, want 1", n)
	}

	start := time.Now()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.done:
	case <-time.After(2 * time.Second):
		t.Fatal("pump did not stop after the listener closed")
	}
	if _, err := l.Accept(); err == nil {
		t.Error("Accept returned a connection after shutdown")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Error("idle peer was not closed on shutdown")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("shutdown took %s", elapsed)
	}
	l.mu.Lock()
	n = len(l.pending)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("%d pending peers left after shutdown", n)
	}
}

// h2c connections are served by http2.Server outside net/http's connection
// table. Stop() must close them too, or live streams survive a stopped proxy.
func TestProxyStopClosesLiveH2CConnection(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	tr := &http2.Transport{AllowHTTP: true}
	cc, err := tr.NewClientConn(conn)
	if err != nil {
		t.Fatalf("open h2c client conn: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := cc.Ping(ctx); err != nil {
		t.Fatalf("ping before stop: %v", err)
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	if err := cc.Ping(ctx2); err == nil {
		t.Fatal("h2c connection survived Stop(); streams can still be served")
	}
}
