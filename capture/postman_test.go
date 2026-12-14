package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func addPostmanRecord(s *Store, r *Record) {
	if r.StartedAt.IsZero() {
		r.StartedAt = time.Now()
	}
	if r.Scheme == "" {
		r.Scheme = "https"
	}
	s.Add(r)
}

func postmanFixture() *Store {
	s := NewStore()
	h := func() []Header {
		return []Header{
			{Key: "Authorization", Value: "Bearer secret-token-xyz"},
			{Key: "Content-Type", Value: "application/json"},
			{Key: "Host", Value: "api.example.com"},
			{Key: "Content-Length", Value: "31"},
		}
	}
	respH := []Header{{Key: "Content-Type", Value: "application/json"}, {Key: "Set-Cookie", Value: "sid=real-session-value"}}
	addPostmanRecord(s, &Record{
		ID: 1, Method: "GET", Host: "api.example.com", Path: "/users/42?role=admin",
		URL: "https://api.example.com/users/42?role=admin", Status: "200", Reason: "OK",
		ReqHeaders: h(), RespHeaders: respH,
		ReqBody: `{"password":"hunter2","name":"a"}`, RespBody: `{"token":"real-token-value","id":42}`,
		ReqRaw:  []byte(`{"password":"hunter2","name":"a"}`),
		RespRaw: []byte(`{"token":"real-token-value","id":42}`),
	})
	addPostmanRecord(s, &Record{
		ID: 2, Method: "GET", Host: "api.example.com", Path: "/users/43?role=user",
		URL: "https://api.example.com/users/43", Status: "401", Reason: "Unauthorized",
		ReqHeaders: h(), RespHeaders: respH,
		RespRaw: []byte(`{"error":"denied"}`),
	})
	addPostmanRecord(s, &Record{
		ID: 3, Method: "POST", Host: "api.example.com", Path: "/users/42",
		URL: "https://api.example.com/users/42", Status: "200", Reason: "OK",
		ReqHeaders: h(), RespHeaders: respH, RespRaw: []byte(`{"ok":true}`),
	})
	addPostmanRecord(s, &Record{
		ID: 4, Method: "GET", Host: "api.example.com", Path: "/health",
		URL: "https://api.example.com/health", Status: "204", Reason: "No Content",
		ReqHeaders: h(),
	})
	addPostmanRecord(s, &Record{
		ID: 5, Method: "GET", Host: "api.example.com", Path: "/app.js",
		URL: "https://api.example.com/app.js", Status: "200", Reason: "OK",
		RespHeaders: []Header{{Key: "Content-Type", Value: "text/javascript"}},
	})
	addPostmanRecord(s, &Record{
		ID: 6, Method: "CONNECT", Host: "api.example.com:443", Path: "api.example.com:443",
		Status: "200", Reason: "Connection established", Tunnel: true,
	})
	addPostmanRecord(s, &Record{
		ID: 7, Method: "GET", Host: "other.example.com",
		Path:   "/v1/orders/550e8400-e29b-41d4-a716-446655440000",
		URL:    "https://other.example.com/v1/orders/550e8400-e29b-41d4-a716-446655440000",
		Status: "200", Reason: "OK", RespRaw: []byte(`{"order":"ok"}`),
	})
	return s
}

func findPostmanItem(folder PostmanItem, name string) *PostmanItem {
	for i := range folder.Item {
		if folder.Item[i].Name == name {
			return &folder.Item[i]
		}
	}
	return nil
}

func TestBuildPostmanCollectionIsATemplateNotATrafficDump(t *testing.T) {
	s := postmanFixture()
	doc, st := BuildPostmanCollection(s.Snapshot(), PostmanOptions{})
	if doc.Info.Schema != postmanSchema {
		t.Errorf("schema = %q", doc.Info.Schema)
	}
	if st.Folders != 2 || st.Items != 4 || st.Skipped != 2 {
		t.Errorf("summary = %+v, want 2 folders / 4 items / 2 skipped", st)
	}
	if len(st.Hosts) != 2 || st.Hosts[0] != "api.example.com" {
		t.Errorf("hosts = %v", st.Hosts)
	}
	var baseVars []string
	for _, v := range doc.Variable {
		if strings.HasPrefix(v.Key, "baseUrl") {
			baseVars = append(baseVars, v.Key)
		}
	}
	if len(baseVars) != 2 || baseVars[0] != "baseUrl" || baseVars[1] != "baseUrl_2" {
		t.Errorf("base variables = %v", baseVars)
	}
	apiFolder := doc.Item[0]
	if apiFolder.Name != "api.example.com" || len(apiFolder.Item) != 3 {
		t.Errorf("api folder = %s with %d items", apiFolder.Name, len(apiFolder.Item))
	}
	users := findPostmanItem(apiFolder, "GET /users/:id")
	if users == nil || users.Request == nil {
		t.Fatal("GET /users/:id was not parameterised")
	}
	if users.Request.URL.Raw != "{{baseUrl}}/users/:id?role=admin" {
		t.Errorf("raw url = %q", users.Request.URL.Raw)
	}
	if len(users.Request.URL.Variable) != 1 || users.Request.URL.Variable[0].Key != "id" ||
		users.Request.URL.Variable[0].Value != "42" {
		t.Errorf("path variables = %+v", users.Request.URL.Variable)
	}
	if len(users.Request.URL.Query) != 1 || users.Request.URL.Query[0].Key != "role" {
		t.Errorf("query = %+v", users.Request.URL.Query)
	}
	var auth string
	for _, h := range users.Request.Header {
		if h.Key == "Authorization" {
			auth = h.Value
		}
		if h.Key == "Host" || h.Key == "Content-Length" {
			t.Errorf("hop/host header leaked: %+v", h)
		}
	}
	if auth != "{{authorization}}" {
		t.Errorf("authorization = %q, want a Postman variable", auth)
	}
	if users.Request.Body == nil || !strings.Contains(users.Request.Body.Raw, "{{password}}") {
		t.Errorf("request body was not redacted: %+v", users.Request.Body)
	}
	if len(users.Response) != 2 || users.Response[0].Code != 200 || users.Response[1].Code != 401 {
		t.Errorf("response examples = %+v, want 200 then 401", users.Response)
	}
	if !strings.Contains(users.Response[0].Body, "{{token}}") {
		t.Errorf("response example not redacted: %q", users.Response[0].Body)
	}
	if !strings.Contains(users.Description, "抓包次数：2") || !strings.Contains(users.Description, "路径变量") {
		t.Errorf("description is not a document: %q", users.Description)
	}
	other := doc.Item[1]
	if item := findPostmanItem(other, "GET /v1/orders/:uuid"); item == nil ||
		item.Request.URL.Raw != "{{baseUrl_2}}/v1/orders/:uuid" {
		t.Errorf("second host variable or UUID path wrong: %+v", item)
	}

	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-token-xyz", "hunter2", "real-token-value", "real-session-value"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("captured credential %q leaked into the collection", secret)
		}
	}
}

func TestPostmanOptionsFilterAndRawPaths(t *testing.T) {
	s := postmanFixture()
	_, st := BuildPostmanCollection(s.Snapshot(), PostmanOptions{IDs: []int{1, 4}})
	if st.Items != 2 || st.Folders != 1 {
		t.Errorf("ID filter summary = %+v", st)
	}
	_, st = BuildPostmanCollection(s.Snapshot(), PostmanOptions{Host: "other"})
	if st.Items != 1 || st.Folders != 1 {
		t.Errorf("host filter summary = %+v", st)
	}
	doc, _ := BuildPostmanCollection(s.Snapshot(), PostmanOptions{RawPaths: true, IDs: []int{1}})
	if item := findPostmanItem(doc.Item[0], "GET /users/42"); item == nil {
		t.Errorf("raw path option did not keep the real path: %+v", doc.Item)
	}
	_, st = BuildPostmanCollection(s.Snapshot(), PostmanOptions{IncludeStatic: true, IDs: []int{5}})
	if st.Items != 1 || st.Skipped != 6 {
		t.Errorf("include-static summary = %+v", st)
	}
	_, st = BuildPostmanCollection(s.Snapshot(), PostmanOptions{MaxExamples: 1})
	if st.Examples != 4 {
		t.Errorf("max-examples summary = %+v", st)
	}
}

func TestExportPostmanWritesParsableCollection(t *testing.T) {
	s := postmanFixture()
	path := filepath.Join(t.TempDir(), "api.postman_collection.json")
	st, err := s.ExportPostman(path, PostmanOptions{Name: "示例接口"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc PostmanDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("exported file is not a valid collection: %v", err)
	}
	if doc.Info.Name != "示例接口" || len(doc.Item) != st.Folders || doc.Info.Schema != postmanSchema {
		t.Errorf("exported doc = %+v / summary %+v", doc.Info, st)
	}
}

// A redacted query placeholder must survive in url.raw so Postman can
// substitute it, while ordinary values stay percent-encoded.
func TestPostmanRawQueryKeepsVariablesLiteral(t *testing.T) {
	s := NewStore()
	addPostmanRecord(s, &Record{
		ID: 1, Method: "GET", Host: "api.example.com", Path: "/search?token=abc&q=a b",
		URL: "https://api.example.com/search", Status: "200", Reason: "OK",
	})
	doc, _ := BuildPostmanCollection(s.Snapshot(), PostmanOptions{})
	raw := doc.Item[0].Item[0].Request.URL.Raw
	if !strings.Contains(raw, "token={{token}}") || !strings.Contains(raw, "q=a+b") {
		t.Errorf("raw query = %q", raw)
	}
}

// Every {{credential}} placeholder must be declared in collection.variable,
// otherwise Postman shows an unresolved variable after importing the doc.
func TestPostmanCollectionDeclaresEveryRedactionVariable(t *testing.T) {
	s := postmanFixture()
	doc, _ := BuildPostmanCollection(s.Snapshot(), PostmanOptions{})
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, v := range doc.Variable {
		declared[v.Key] = true
	}
	for _, name := range []string{"authorization", "password", "token", "set_cookie"} {
		if !declared[name] {
			t.Errorf("placeholder %s is not declared in collection.variable", name)
		}
	}
	var seen []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.Contains(line, "{{") {
			seen = append(seen, line)
		}
	}
	for _, line := range seen {
		for _, token := range strings.Split(line, "{{")[1:] {
			name := strings.SplitN(token, "}}", 2)[0]
			if strings.HasPrefix(name, "baseUrl") || name == "id" || name == "uuid" {
				continue
			}
			if !declared[name] {
				t.Errorf("undeclared placeholder {{%s}} in %q", name, line)
			}
		}
	}
}

// urlencoded bodies do not need an options object at all.
func TestPostmanUrlencodedBodyHasNoOptionsObject(t *testing.T) {
	s := NewStore()
	addPostmanRecord(s, &Record{
		ID: 1, Method: "POST", Host: "api.example.com", Path: "/form",
		Status: "200", Reason: "OK", ReqRaw: []byte("a=1&password=secret"),
		ReqHeaders: []Header{{Key: "Content-Type", Value: "application/x-www-form-urlencoded"}},
	})
	doc, _ := BuildPostmanCollection(s.Snapshot(), PostmanOptions{})
	body := doc.Item[0].Item[0].Request.Body
	if body == nil || body.Mode != "urlencoded" || body.Options != nil {
		t.Fatalf("urlencoded body = %+v", body)
	}
	for _, p := range body.Urlencoded {
		if p.Key == "password" && p.Value != "{{password}}" {
			t.Errorf("form credential not redacted: %+v", p)
		}
	}
}
