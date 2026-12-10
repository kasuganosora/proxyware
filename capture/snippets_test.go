package capture

import (
	"strings"
	"testing"
)

func snippetRecord() *Record {
	return &Record{
		ID: 7, Method: "POST", URL: "http://api.example.com/v1/items?q=1",
		Host: "api.example.com", Path: "/v1/items?q=1", Scheme: "http",
		Status: "200",
		ReqHeaders: []Header{
			{Key: "Content-Type", Value: "application/json"},
			{Key: "X-Token", Value: `a"b`},
			{Key: "Host", Value: "api.example.com"},
			{Key: "Connection", Value: "keep-alive"},
			{Key: "Content-Length", Value: "12"},
		},
		ReqRaw:  []byte("{\"name\":\"line\nbreak\"}"),
		ReqBody: "{\"name\":\"line\nbreak\"}",
	}
}

// Every language must describe the SAME request: method, absolute URL, user
// headers and body, without ever emitting hop-by-hop or Host headers.
func TestSnippetLanguagesDescribeTheSameRequest(t *testing.T) {
	r := snippetRecord()
	for _, kind := range SnippetKinds {
		t.Run(string(kind), func(t *testing.T) {
			parsed, err := ParseSnippetKind(kind.Label())
			if err != nil || parsed != kind {
				t.Fatalf("ParseSnippetKind(%s) = %q, %v", kind.Label(), parsed, err)
			}
			code, err := r.Snippet(kind)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"api.example.com/v1/items", "POST", "Content-Type", "X-Token"} {
				if !strings.Contains(code, want) {
					t.Errorf("%s snippet missing %q:\n%s", kind, want, code)
				}
			}
			for _, bad := range []string{"keep-alive", "Content-Length", "Host: api.example.com"} {
				if strings.Contains(code, bad) {
					t.Errorf("%s snippet leaked %q:\n%s", kind, bad, code)
				}
			}
			if kind != SnippetCurl {
				// cURL uses single-quote shell escaping, not JSON strings.
				if !strings.Contains(code, `a\"b`) {
					t.Errorf("%s snippet did not escape the header quote:\n%s", kind, code)
				}
				if !strings.Contains(code, `\n`) {
					t.Errorf("%s snippet did not escape the body newline:\n%s", kind, code)
				}
			} else if !strings.Contains(code, `a"b`) {
				t.Errorf("cURL did not keep the header value verbatim:\n%s", code)
			}
		})
	}
}

func TestSnippetLanguageSpecificShapes(t *testing.T) {
	r := snippetRecord()
	checks := map[SnippetKind][]string{
		SnippetCurl:   {"curl -X 'POST'", "--data-raw"},
		SnippetPython: {"import requests", "requests.request(", "headers = {"},
		SnippetJS:     {"await fetch(", "headers: {", "console.log("},
		SnippetGo:     {"http.NewRequest(", "http.DefaultClient.Do(req)", "req.Header.Set("},
		SnippetSwift:  {"URLRequest(url: url)", "URLSession.shared.dataTask", "forHTTPHeaderField:"},
	}
	for kind, wants := range checks {
		code, err := r.Snippet(kind)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(code, want) {
				t.Errorf("%s missing %q:\n%s", kind, want, code)
			}
		}
	}
}

func TestSnippetRejectsTunnelAndUnknownKind(t *testing.T) {
	if _, err := (&Record{Tunnel: true}).Snippet(SnippetPython); err == nil {
		t.Fatal("tunnel produced a request snippet")
	}
	if _, err := snippetRecord().Snippet(SnippetKind("ruby")); err == nil {
		t.Fatal("unknown language was accepted")
	}
	if _, err := ParseSnippetKind("ruby"); err == nil {
		t.Fatal("ParseSnippetKind accepted an unknown language")
	}
	if got, err := ParseSnippetKind("js"); err != nil || got != SnippetJS {
		t.Fatalf("js alias = %q, %v", got, err)
	}
}

func TestSnippetBinaryBodyIsNotInlined(t *testing.T) {
	r := snippetRecord()
	r.ReqRaw = []byte{0x00, 0x01, 0xff}
	code, err := r.Snippet(SnippetPython)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(code, "二进制请求体未内联") || strings.Contains(code, "data =") {
		t.Fatalf("binary body was mangled into code:\n%s", code)
	}
}
