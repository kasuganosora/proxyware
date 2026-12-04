package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// FieldDiff is one changed aspect between two sessions. DiffView renders
// Left/Right side by side; DiffText is the plain-text fallback for reports.
type FieldDiff struct {
	Field string
	Left  string
	Right string
}

// DiffRecords compares two sessions the way a replay comparison needs it:
// metadata, decoded-free raw bodies and every header name that changed.
func DiffRecords(a, b Record) []FieldDiff {
	var out []FieldDiff
	add := func(field, l, r string) {
		if l != r {
			out = append(out, FieldDiff{Field: field, Left: l, Right: r})
		}
	}
	add("方法", a.Method, b.Method)
	add("URL", a.URL, b.URL)
	add("状态", a.StatusLabel(), b.StatusLabel())
	add("协议", a.ProtocolLabel(), b.ProtocolLabel())
	add("耗时", a.DurationLabel(), b.DurationLabel())
	add("响应大小", a.SizeLabel(), b.SizeLabel())
	add("请求体", bodyDigest(a.ReqRaw), bodyDigest(b.ReqRaw))
	add("响应体", bodyDigest(a.RespRaw), bodyDigest(b.RespRaw))
	add("规则命中", strings.Join(a.RuleHits, ", "), strings.Join(b.RuleHits, ", "))

	for _, f := range diffHeaders("请求头", a.ReqHeaders, b.ReqHeaders) {
		out = append(out, f)
	}
	for _, f := range diffHeaders("响应头", a.RespHeaders, b.RespHeaders) {
		out = append(out, f)
	}
	return out
}

func bodyDigest(raw []byte) string {
	if len(raw) == 0 {
		return "(empty)"
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%d B · %s", len(raw), hex.EncodeToString(sum[:4]))
}

func headerIndex(hs []Header) map[string][]string {
	m := make(map[string][]string)
	for _, h := range hs {
		k := strings.ToLower(strings.TrimSpace(h.Key))
		m[k] = append(m[k], h.Value)
	}
	return m
}

func diffHeaders(label string, left, right []Header) []FieldDiff {
	a, b := headerIndex(left), headerIndex(right)
	keys := make(map[string]bool)
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []FieldDiff
	for _, k := range names {
		l, r := strings.Join(a[k], "; "), strings.Join(b[k], "; ")
		if l != r {
			out = append(out, FieldDiff{Field: label + " " + k, Left: l, Right: r})
		}
	}
	return out
}

// DiffText renders a comparison as plain text for the inspector/CLI.
func DiffText(a, b Record) string {
	diffs := DiffRecords(a, b)
	if len(diffs) == 0 {
		return fmt.Sprintf("#%d 与 #%d 没有差异", a.ID, b.ID)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "#%d → #%d，共 %d 处差异\n\n", a.ID, b.ID, len(diffs))
	for _, d := range diffs {
		fmt.Fprintf(&out, "%s\n  - %s\n  + %s\n", d.Field,
			valueOrEmpty(d.Left), valueOrEmpty(d.Right))
	}
	return out.String()
}

func valueOrEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(无)"
	}
	return s
}
