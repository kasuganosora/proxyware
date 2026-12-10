package main

import (
	"strings"
	"testing"

	"proxyware/capture"
)

func TestRequestSnippetMatchesKernelGenerator(t *testing.T) {
	store := capture.NewStore()
	store.Add(&capture.Record{
		Method: "POST", URL: "http://api.example.com/v1",
		Host: "api.example.com", Path: "/v1", Status: "200",
		ReqRaw: []byte("body"),
	})
	store.Add(&capture.Record{
		Method: "CONNECT", Host: "t.example.com:443", Tunnel: true, Status: "200",
	})
	records := store.Snapshot()
	for _, kind := range capture.SnippetKinds {
		got, err := requestSnippet(store, records, string(kind), 0)
		if err != nil {
			t.Fatal(err)
		}
		want, err := records[0].Snippet(kind)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, want) || !strings.Contains(got, kind.Label()) {
			t.Fatalf("%s CLI snippet differs from the kernel generator:\\n%s", kind, got)
		}
	}
	if _, err := requestSnippet(store, records, "ruby", 0); err == nil {
		t.Error("unknown language was accepted")
	}
	if _, err := requestSnippet(store, records, "python", 999); err == nil {
		t.Error("missing #ID was accepted")
	}
	if _, err := requestSnippet(store, records, "python", records[1].ID); err == nil {
		t.Error("tunnel #ID produced code")
	}
}
