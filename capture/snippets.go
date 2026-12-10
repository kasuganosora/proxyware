package capture

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// SnippetKind is one code-generation target. Proxyman/Charles expose these as
// "Copy as ..."; the generator lives in the kernel so the GUI, the CLI and
// exported artifacts all produce byte-identical snippets for one session.
type SnippetKind string

const (
	SnippetCurl   SnippetKind = "curl"
	SnippetPython SnippetKind = "python"
	SnippetJS     SnippetKind = "javascript"
	SnippetGo     SnippetKind = "go"
	SnippetSwift  SnippetKind = "swift"
)

// SnippetKinds is the display order used by the code view and -snippet.
var SnippetKinds = []SnippetKind{
	SnippetCurl, SnippetPython, SnippetJS, SnippetGo, SnippetSwift,
}

// Label is the short, stable UI name of a target.
func (k SnippetKind) Label() string {
	switch k {
	case SnippetCurl:
		return "cURL"
	case SnippetPython:
		return "Python"
	case SnippetJS:
		return "JavaScript"
	case SnippetGo:
		return "Go"
	case SnippetSwift:
		return "Swift"
	default:
		return ""
	}
}

// ParseSnippetKind accepts both the canonical value and the display label, so
// a CLI flag and a GUI label cannot drift apart.
func ParseSnippetKind(s string) (SnippetKind, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	for _, k := range SnippetKinds {
		if v == string(k) || v == strings.ToLower(k.Label()) || v == "js" && k == SnippetJS {
			return k, nil
		}
	}
	return "", fmt.Errorf("未知代码语言 %q（可用：%s）", s, snippetKindList())
}

func snippetKindList() string {
	parts := make([]string, 0, len(SnippetKinds))
	for _, k := range SnippetKinds {
		parts = append(parts, string(k))
	}
	return strings.Join(parts, ", ")
}

// quoteSnippet emits a JSON string literal. That syntax is also valid in
// Python, JavaScript, Go and Swift for ordinary (UTF-8, non-control) text,
// unlike strconv.Quote's \xNN escapes which Swift does not understand.
func quoteSnippet(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// snippetParts returns the reusable ingredients of a generated request:
// absolute URL, upper-cased method, user headers, and a printable body.
func (r *Record) snippetParts() (string, string, []Header, string, bool) {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = "GET"
	}
	headers := make([]Header, 0, len(r.ReqHeaders))
	for _, h := range r.ReqHeaders {
		key := strings.TrimSpace(h.Key)
		low := strings.ToLower(key)
		if key == "" || low == "content-length" || low == "host" ||
			isHopHeader(low) || strings.HasPrefix(key, ":") {
			continue
		}
		headers = append(headers, Header{Key: key, Value: h.Value})
	}
	raw := r.ReqRaw
	if len(raw) == 0 {
		raw = []byte(r.ReqBody)
	}
	body, printable := "", len(raw) == 0
	if len(raw) > 0 && utf8Printable(raw) {
		body, printable = string(raw), true
	}
	return r.AbsoluteURL(), method, headers, body, printable
}

func utf8Printable(b []byte) bool {
	if !isPrintable(b) {
		return false
	}
	// Invalid UTF-8 would be rewritten as U+FFFD by the JSON quoting, so
	// such a body belongs in the Hex inspector instead of generated code.
	return utf8.Valid(b)
}

// Snippet renders one session as runnable code in the requested language.
func (r *Record) Snippet(kind SnippetKind) (string, error) {
	if r.Tunnel {
		return "", fmt.Errorf("未解密的 CONNECT 隧道没有可生成的请求代码")
	}
	switch kind {
	case SnippetCurl, SnippetPython, SnippetJS, SnippetGo, SnippetSwift:
	default:
		return "", fmt.Errorf("未知代码语言 %q", kind)
	}
	if kind == SnippetCurl {
		return r.CurlCommand(), nil
	}
	url, method, headers, body, printable := r.snippetParts()
	var b strings.Builder
	switch kind {
	case SnippetPython:
		b.WriteString("import requests\n\nurl = " + quoteSnippet(url) + "\n")
		b.WriteString("headers = {\n")
		for _, h := range headers {
			fmt.Fprintf(&b, "    %s: %s,\n", quoteSnippet(h.Key), quoteSnippet(h.Value))
		}
		b.WriteString("}\n")
		args := "headers=headers"
		if body != "" {
			fmt.Fprintf(&b, "data = %s\n", quoteSnippet(body))
			args += ", data=data.encode()"
		}
		if !printable {
			b.WriteString("# 二进制请求体未内联，请在 Hex 视图中查看\n")
		}
		fmt.Fprintf(&b, "\nresp = requests.request(%s, url, %s)\n", quoteSnippet(method), args)
		b.WriteString("print(resp.status_code, resp.text)\n")
	case SnippetJS:
		fmt.Fprintf(&b, "const response = await fetch(%s, {\n  method: %s,\n",
			quoteSnippet(url), quoteSnippet(method))
		b.WriteString("  headers: {\n")
		for _, h := range headers {
			fmt.Fprintf(&b, "    %s: %s,\n", quoteSnippet(h.Key), quoteSnippet(h.Value))
		}
		b.WriteString("  },\n")
		if body != "" {
			fmt.Fprintf(&b, "  body: %s,\n", quoteSnippet(body))
		}
		if !printable {
			b.WriteString("  // 二进制请求体未内联，请在 Hex 视图中查看\n")
		}
		b.WriteString("});\nconsole.log(response.status, await response.text());\n")
	case SnippetGo:
		b.WriteString("package main\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n")
		if body != "" {
			b.WriteString("\t\"strings\"\n")
		}
		b.WriteString(")\n\nfunc main() {\n")
		bodyArg := "nil"
		if body != "" {
			fmt.Fprintf(&b, "\tbody := strings.NewReader(%s)\n", quoteSnippet(body))
			bodyArg = "body"
		}
		if !printable {
			b.WriteString("\t// 二进制请求体未内联，请在 Hex 视图中查看\n")
		}
		fmt.Fprintf(&b, "\treq, err := http.NewRequest(%s, %s, %s)\n",
			quoteSnippet(method), quoteSnippet(url), bodyArg)
		b.WriteString("\tif err != nil { panic(err) }\n")
		for _, h := range headers {
			fmt.Fprintf(&b, "\treq.Header.Set(%s, %s)\n", quoteSnippet(h.Key), quoteSnippet(h.Value))
		}
		b.WriteString("\tresp, err := http.DefaultClient.Do(req)\n")
		b.WriteString("\tif err != nil { panic(err) }\n\tdefer resp.Body.Close()\n")
		b.WriteString("\tfmt.Println(resp.Status)\n}\n")
	case SnippetSwift:
		fmt.Fprintf(&b, "import Foundation\n\nlet url = URL(string: %s)!\n", quoteSnippet(url))
		b.WriteString("var request = URLRequest(url: url)\n")
		fmt.Fprintf(&b, "request.httpMethod = %s\n", quoteSnippet(method))
		for _, h := range headers {
			fmt.Fprintf(&b, "request.setValue(%s, forHTTPHeaderField: %s)\n",
				quoteSnippet(h.Value), quoteSnippet(h.Key))
		}
		if body != "" {
			fmt.Fprintf(&b, "request.httpBody = %s.data(using: .utf8)\n", quoteSnippet(body))
		}
		if !printable {
			b.WriteString("// 二进制请求体未内联，请在 Hex 视图中查看\n")
		}
		b.WriteString("URLSession.shared.dataTask(with: request) { data, response, error in\n")
		b.WriteString("    if let http = response as? HTTPURLResponse { print(http.statusCode) }\n")
		b.WriteString("    if let data = data { print(String(decoding: data, as: UTF8.self)) }\n")
		b.WriteString("}.resume()\n")
	}
	return b.String(), nil
}
