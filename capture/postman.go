package capture

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// PostmanOptions controls how a capture log becomes an API document. The
// default is a template, not a traffic dump: static assets are excluded,
// numeric/UUID path segments are parameterised, and every (method, path)
// pair collapses into one item with a few real response examples.
type PostmanOptions struct {
	Name          string `json:"name,omitempty"`
	Host          string `json:"host,omitempty"`
	IDs           []int  `json:"ids,omitempty"`
	IncludeStatic bool   `json:"include_static,omitempty"`
	RawPaths      bool   `json:"raw_paths,omitempty"`
	MaxExamples   int    `json:"max_examples,omitempty"`
}

// PostmanSummary is the observable result of a document build.
type PostmanSummary struct {
	Items    int      `json:"items"`
	Folders  int      `json:"folders"`
	Examples int      `json:"examples"`
	Skipped  int      `json:"skipped"`
	Hosts    []string `json:"hosts"`
}

type PostmanVariable struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`
}

type PostmanPair struct {
	Key         string `json:"key"`
	Value       string `json:"value,omitempty"`
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
}

type PostmanHeader struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
}

type PostmanURL struct {
	Raw      string            `json:"raw"`
	Host     []string          `json:"host"`
	Path     []string          `json:"path,omitempty"`
	Query    []PostmanPair     `json:"query,omitempty"`
	Variable []PostmanVariable `json:"variable,omitempty"`
}

type PostmanRawOptions struct {
	Language string `json:"language,omitempty"`
}

type PostmanBodyOptions struct {
	Raw *PostmanRawOptions `json:"raw,omitempty"`
}

type PostmanBody struct {
	Mode       string              `json:"mode"`
	Raw        string              `json:"raw,omitempty"`
	Urlencoded []PostmanPair       `json:"urlencoded,omitempty"`
	Options    *PostmanBodyOptions `json:"options,omitempty"`
	Disabled   bool                `json:"disabled,omitempty"`
}

type PostmanRequest struct {
	Method      string          `json:"method"`
	Description string          `json:"description,omitempty"`
	Header      []PostmanHeader `json:"header,omitempty"`
	Body        *PostmanBody    `json:"body,omitempty"`
	URL         PostmanURL      `json:"url"`
}

type PostmanResponse struct {
	Name                   string          `json:"name"`
	Status                 string          `json:"status"`
	Code                   int             `json:"code"`
	Header                 []PostmanHeader `json:"header,omitempty"`
	Cookie                 []any           `json:"cookie"`
	Body                   string          `json:"body,omitempty"`
	PostmanPreviewLanguage string          `json:"_postman_previewlanguage,omitempty"`
}

// PostmanItem is either a host folder (Item set) or a request (Request set).
type PostmanItem struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Item        []PostmanItem     `json:"item,omitempty"`
	Request     *PostmanRequest   `json:"request,omitempty"`
	Response    []PostmanResponse `json:"response,omitempty"`
}

type PostmanInfo struct {
	ID          string `json:"_postman_id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Schema      string `json:"schema"`
}

// PostmanDoc is a Postman Collection v2.1 document, built in the kernel so
// the CLI, the GUI and the control API all emit byte-identical collections.
type PostmanDoc struct {
	Info     PostmanInfo       `json:"info"`
	Item     []PostmanItem     `json:"item"`
	Variable []PostmanVariable `json:"variable,omitempty"`
}

const postmanSchema = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"

var (
	postmanUUID         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	postmanHex          = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	postmanNum          = regexp.MustCompile(`^[0-9]+$`)
	postmanSensitiveKey = []string{
		"password", "passwd", "pwd", "token", "secret", "api_key", "apikey",
		"access_key", "authorization", "credential", "private_key", "session",
		"cookie", "signature", "sign", "access-token", "auth",
	}
)

var staticExtensions = []string{
	".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
	".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp3", ".mp4", ".wasm",
}

// postmanGroup is one (host, method, path template) endpoint. hostVar is
// filled in after hosts are ordered, so each folder gets its own baseUrl.
type postmanGroup struct {
	host, method, path, tpl, hostVar string
	vars                             []PostmanVariable
	records                          []*Record
}

// postmanEligible rejects sessions that are not API calls: opaque tunnels,
// unfinished or failed exchanges and static assets. An operator can opt back
// into static assets with IncludeStatic.
func postmanEligible(r *Record, opts PostmanOptions) bool {
	if r.Tunnel || r.Status == "..." || r.Status == "ERR" || r.Err != "" ||
		strings.EqualFold(r.Method, "CONNECT") || strings.TrimSpace(r.Host) == "" {
		return false
	}
	if opts.IncludeStatic {
		return true
	}
	return !postmanStatic(r)
}

func postmanStatic(r *Record) bool {
	path := r.Path
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	lower := strings.ToLower(path)
	for _, ext := range staticExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	ct := strings.ToLower(headerValue(r.RespHeaders, "Content-Type"))
	for _, prefix := range []string{"image/", "font/", "text/css", "application/javascript", "text/javascript"} {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

// postmanTemplatePath turns /users/42/orders/9cd0... into
// /users/:id/orders/:uuid, returning the example values as path variables.
func postmanTemplatePath(path string) (string, []PostmanVariable) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	vars := map[string]string{}
	for i, p := range parts {
		switch {
		case postmanUUID.MatchString(p):
			parts[i], vars["uuid"] = ":uuid", p
		case postmanHex.MatchString(p):
			parts[i], vars["hash"] = ":hash", p
		case postmanNum.MatchString(p):
			key := "id"
			if _, ok := vars["id"]; ok {
				key = fmt.Sprintf("id%d", i)
			}
			parts[i], vars[key] = ":"+key, p
		}
	}
	out := make([]PostmanVariable, 0, len(vars))
	for k, v := range vars {
		out = append(out, PostmanVariable{Key: k, Value: v, Description: "抓包中的路径变量示例值"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return "/" + strings.Join(parts, "/"), out
}

// postmanVars records every credential placeholder emitted into the
// collection. Postman does not resolve an undeclared variable, so each one
// must also appear in collection.variable with an empty value for the
// operator to fill in.
type postmanVars map[string]bool

// postmanVarName turns a captured key such as "X-Auth-Token" into a legal
// Postman variable name, so header, query and JSON placeholders agree.
func postmanVarName(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	name := strings.Trim(b.String(), "_")
	if name == "" {
		return "credential"
	}
	return name
}

func (v postmanVars) use(key string) string {
	name := postmanVarName(key)
	v[name] = true
	return "{{" + name + "}}"
}

func sensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, s := range postmanSensitiveKey {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// postmanRedactJSON keeps the shape of a request/response example but
// replaces credential-like string fields with Postman variables. A document
// handed to a teammate must not carry the captured token.
func postmanRedactJSON(text string, vars postmanVars) string {
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return text
	}
	redactValue(v, vars)
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return text
	}
	return string(data)
}

func redactValue(v any, vars postmanVars) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if _, ok := child.(string); ok && sensitiveKey(k) {
				x[k] = vars.use(k)
				continue
			}
			redactValue(child, vars)
		}
	case []any:
		for _, child := range x {
			redactValue(child, vars)
		}
	}
}

func postmanHeaderValue(key, value string, vars postmanVars) string {
	if sensitiveKey(key) {
		return vars.use(key)
	}
	return value
}

func postmanText(raw []byte, fallback string) (string, bool) {
	b := raw
	if len(b) == 0 {
		b = []byte(fallback)
	}
	if len(b) == 0 || !utf8.Valid(b) || !isPrintable(b) {
		return "", false
	}
	return string(b), true
}

// BuildPostmanCollection groups the capture log into a portable API
// document. Every item is derived from real traffic: its headers, query and
// body are examples from the first matching session, its response examples
// are real replies, and its description records the observed status codes.
func BuildPostmanCollection(records []Record, opts PostmanOptions) (PostmanDoc, PostmanSummary) {
	var summary PostmanSummary
	want := make(map[int]bool, len(opts.IDs))
	for _, id := range opts.IDs {
		want[id] = true
	}
	hostFilter := strings.ToLower(strings.TrimSpace(opts.Host))
	maxExamples := opts.MaxExamples
	if maxExamples <= 0 {
		maxExamples = 2
	}
	if maxExamples > 5 {
		maxExamples = 5
	}

	groups := map[string]*postmanGroup{}
	order := []string{}
	var latest time.Time
	for i := range records {
		r := &records[i]
		if !postmanEligible(r, opts) || (len(want) > 0 && !want[r.ID]) {
			summary.Skipped++
			continue
		}
		if hostFilter != "" && !strings.Contains(strings.ToLower(r.Host), hostFilter) {
			summary.Skipped++
			continue
		}
		path := r.Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if j := strings.IndexByte(path, '?'); j >= 0 {
			path = path[:j]
		}
		tpl, vars := path, []PostmanVariable(nil)
		if !opts.RawPaths {
			tpl, vars = postmanTemplatePath(path)
		}
		method := strings.ToUpper(r.Method)
		if method == "" {
			method = "GET"
		}
		key := r.Host + "\x00" + method + "\x00" + tpl
		g, ok := groups[key]
		if !ok {
			g = &postmanGroup{host: r.Host, method: method, path: path, tpl: tpl, vars: vars}
			groups[key] = g
			order = append(order, key)
		}
		g.records = append(g.records, r)
		if r.StartedAt.After(latest) {
			latest = r.StartedAt
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := groups[order[i]], groups[order[j]]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.tpl != b.tpl {
			return a.tpl < b.tpl
		}
		return a.method < b.method
	})

	byHost := map[string][]*postmanGroup{}
	hostOrder := []string{}
	for _, key := range order {
		g := groups[key]
		if _, ok := byHost[g.host]; !ok {
			hostOrder = append(hostOrder, g.host)
		}
		byHost[g.host] = append(byHost[g.host], g)
	}
	sort.Strings(hostOrder)

	// One baseUrl variable per host keeps a multi-host collection usable:
	// Postman environments can override any of them without editing items.
	variables := []PostmanVariable{}
	for i, host := range hostOrder {
		key := "baseUrl"
		if i > 0 {
			key = fmt.Sprintf("baseUrl_%d", i+1)
		}
		scheme := "https"
		if g := byHost[host][0]; len(g.records) > 0 && strings.HasPrefix(g.records[0].Scheme, "http") {
			scheme = g.records[0].Scheme
		}
		for _, g := range byHost[host] {
			g.hostVar = key
		}
		variables = append(variables, PostmanVariable{
			Key: key, Value: scheme + "://" + host, Type: "string",
			Description: host + " 的接口根地址",
		})
	}
	for _, k := range []string{"access_token", "api_key", "cookie"} {
		variables = append(variables, PostmanVariable{
			Key: k, Value: "", Type: "string", Description: "凭据占位符，抓包中的原值已脱敏",
		})
	}

	used := postmanVars{}
	folders := make([]PostmanItem, 0, len(hostOrder))
	for i, host := range hostOrder {
		key := "baseUrl"
		if i > 0 {
			key = fmt.Sprintf("baseUrl_%d", i+1)
		}
		items := make([]PostmanItem, 0, len(byHost[host]))
		for _, g := range byHost[host] {
			items = append(items, postmanItem(g, maxExamples, &summary, used))
		}
		folders = append(folders, PostmanItem{
			Name:        host,
			Description: fmt.Sprintf("%s · %d 个接口 · 根地址变量 {{%s}}", host, len(items), key),
			Item:        items,
		})
		summary.Folders++
	}
	// Declare every placeholder the items actually emitted. A fixed short
	// list would leave {{authorization}}, {{password}} and friends unresolved
	// after import, which makes the generated document look broken.
	declared := make(map[string]bool, len(variables))
	for _, v := range variables {
		declared[v.Key] = true
	}
	extra := make([]string, 0, len(used))
	for k := range used {
		if !declared[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		variables = append(variables, PostmanVariable{
			Key: k, Value: "", Type: "string", Description: "凭据占位符，抓包中的原值已脱敏",
		})
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "Proxyware 接口文档"
	}
	when := "未知"
	if !latest.IsZero() {
		when = latest.UTC().Format("2006-01-02 15:04 UTC")
	}
	doc := PostmanDoc{
		Info: PostmanInfo{
			Name: name,
			Description: fmt.Sprintf("从 %d 条抓包会话整理的接口文档模板。\n\n"+
				"- 相同 方法+路径 合并为一个接口，数字 / UUID / 长十六进制路径已参数化\n"+
				"- 请求头、Query、Body 取自真实抓包样例，凭据类字段已替换为 Postman 变量\n"+
				"- 每个接口附带最多 %d 个真实响应示例\n"+
				"- 抓包时间：%s", len(records), maxExamples, when),
			Schema: postmanSchema,
		},
		Item:     folders,
		Variable: variables,
	}
	summary.Hosts = hostOrder
	return doc, summary
}

func postmanItem(g *postmanGroup, maxExamples int, summary *PostmanSummary, vars postmanVars) PostmanItem {
	first := g.records[0]
	path := g.tpl
	query := []PostmanPair{}
	seenQuery := map[string]bool{}
	statusCount := map[string]int{}
	ids := make([]string, 0, len(g.records))
	contentType := ""
	for _, r := range g.records {
		ids = append(ids, "#"+strconv.Itoa(r.ID))
		statusCount[r.Status]++
		if ct := headerValue(r.RespHeaders, "Content-Type"); ct != "" && contentType == "" {
			contentType = ct
		}
		if u, err := url.Parse(r.Path); err == nil {
			for k, vs := range u.Query() {
				if seenQuery[k] || len(vs) == 0 {
					continue
				}
				seenQuery[k] = true
				v := vs[0]
				if sensitiveKey(k) {
					v = vars.use(k)
				}
				query = append(query, PostmanPair{Key: k, Value: v,
					Description: "抓包样例值（#" + strconv.Itoa(r.ID) + "）"})
			}
		}
	}
	sort.Slice(query, func(i, j int) bool { return query[i].Key < query[j].Key })

	headers := []PostmanHeader{}
	seenHeader := map[string]bool{}
	for _, h := range first.ReqHeaders {
		low := strings.ToLower(strings.TrimSpace(h.Key))
		if low == "" || isHopHeader(low) || low == "host" || low == "content-length" ||
			strings.HasPrefix(low, ":") || seenHeader[low] {
			continue
		}
		seenHeader[low] = true
		headers = append(headers, PostmanHeader{
			Key: h.Key, Value: postmanHeaderValue(h.Key, h.Value, vars), Type: "text",
			Description: "抓包样例（#" + strconv.Itoa(first.ID) + "）",
		})
	}

	rawQuery := ""
	if len(query) > 0 {
		parts := make([]string, 0, len(query))
		for _, q := range query {
			value := q.Value
			// A {{variable}} must stay literal in raw: percent-encoding the
			// braces would stop Postman from resolving the placeholder.
			if !strings.Contains(value, "{{") {
				value = url.QueryEscape(value)
			}
			parts = append(parts, url.QueryEscape(q.Key)+"="+value)
		}
		rawQuery = "?" + strings.Join(parts, "&")
	}
	pathParts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(pathParts) == 1 && pathParts[0] == "" {
		pathParts = nil
	}
	req := &PostmanRequest{
		Method: g.method,
		URL: PostmanURL{
			Raw:  "{{" + g.hostVar + "}}" + path + rawQuery,
			Host: []string{"{{" + g.hostVar + "}}"},
			Path: pathParts, Query: query, Variable: g.vars,
		},
		Header: headers,
		Body:   postmanRequestBody(first, vars),
	}

	examples := postmanExamples(g.records, maxExamples, vars)
	summary.Examples += len(examples)
	statuses := make([]string, 0, len(statusCount))
	for k := range statusCount {
		statuses = append(statuses, k)
	}
	sort.Strings(statuses)
	statusText := make([]string, 0, len(statuses))
	for _, s := range statuses {
		statusText = append(statusText, fmt.Sprintf("%s (%d)", s, statusCount[s]))
	}
	desc := fmt.Sprintf("**%s %s**\n\n- 抓包次数：%d\n- 状态码：%s\n- 来源会话：%s",
		g.method, path, len(g.records), strings.Join(statusText, " / "), strings.Join(ids, "、"))
	if contentType != "" {
		desc += "\n- 响应类型：" + contentType
	}
	if len(g.vars) > 0 {
		names := make([]string, 0, len(g.vars))
		for _, v := range g.vars {
			names = append(names, v.Key+"="+v.Value)
		}
		desc += "\n- 路径变量：" + strings.Join(names, ", ") + "（可在 Postman 中替换）"
	}
	summary.Items++
	return PostmanItem{
		Name: g.method + " " + path, Description: desc,
		Request: req, Response: examples,
	}
}

func postmanRequestBody(r *Record, vars postmanVars) *PostmanBody {
	text, ok := postmanText(r.ReqRaw, r.ReqBody)
	if !ok || text == "" {
		return nil
	}
	ct := strings.ToLower(headerValue(r.ReqHeaders, "Content-Type"))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		values, err := url.ParseQuery(text)
		if err == nil {
			keys := make([]string, 0, len(values))
			for k := range values {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			pairs := make([]PostmanPair, 0, len(keys))
			for _, k := range keys {
				v := values[k][0]
				if sensitiveKey(k) {
					v = vars.use(k)
				}
				pairs = append(pairs, PostmanPair{Key: k, Value: v})
			}
			return &PostmanBody{Mode: "urlencoded", Urlencoded: pairs}
		}
	}
	language := "text"
	if strings.Contains(ct, "json") || json.Valid([]byte(text)) {
		language = "json"
		text = postmanRedactJSON(text, vars)
	} else if strings.Contains(ct, "xml") {
		language = "xml"
	} else if strings.Contains(ct, "html") {
		language = "html"
	} else if strings.Contains(ct, "javascript") {
		language = "javascript"
	}
	b := &PostmanBody{Mode: "raw", Raw: text}
	b.Options = &PostmanBodyOptions{Raw: &PostmanRawOptions{Language: language}}
	return b
}

func postmanExamples(records []*Record, maxExamples int, vars postmanVars) []PostmanResponse {
	// Success responses make better documentation examples; failures follow
	// so error shapes are still discoverable.
	sorted := append([]*Record(nil), records...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return exampleRank(sorted[i].Status) < exampleRank(sorted[j].Status)
	})
	out := []PostmanResponse{}
	seen := map[string]bool{}
	for _, r := range sorted {
		if len(out) >= maxExamples {
			break
		}
		text, ok := postmanText(r.RespRaw, r.RespBody)
		if !ok {
			text = ""
		}
		if json.Valid([]byte(text)) {
			text = postmanRedactJSON(text, vars)
		}
		key := r.Status + "\x00" + text
		if seen[key] {
			continue
		}
		seen[key] = true
		code, _ := strconv.Atoi(r.Status)
		language := "text"
		if json.Valid([]byte(text)) {
			language = "json"
		} else if strings.Contains(strings.ToLower(headerValue(r.RespHeaders, "Content-Type")), "html") {
			language = "html"
		}
		headers := []PostmanHeader{}
		for _, h := range r.RespHeaders {
			low := strings.ToLower(h.Key)
			if isHopHeader(low) || low == "content-length" || strings.HasPrefix(low, ":") {
				continue
			}
			headers = append(headers, PostmanHeader{
				Key: h.Key, Value: postmanHeaderValue(h.Key, h.Value, vars), Type: "text",
			})
		}
		out = append(out, PostmanResponse{
			Name:   fmt.Sprintf("#%d %s %s", r.ID, r.Status, r.Reason),
			Status: r.Reason, Code: code, Header: headers, Cookie: []any{},
			Body: text, PostmanPreviewLanguage: language,
		})
	}
	return out
}

func exampleRank(status string) int {
	code, err := strconv.Atoi(status)
	if err != nil {
		return 3
	}
	if code >= 200 && code < 300 {
		return 0
	}
	if code >= 400 {
		return 1
	}
	return 2
}

// ExportPostman writes a Postman Collection v2.1 JSON file from the store's
// snapshot, so an in-flight exchange can never appear half-written.
func (s *Store) ExportPostman(path string, opts PostmanOptions) (PostmanSummary, error) {
	records := s.Snapshot()
	doc, summary := BuildPostmanCollection(records, opts)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return summary, fmt.Errorf("序列化 Postman 集合失败: %w", err)
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return summary, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return summary, nil
}
