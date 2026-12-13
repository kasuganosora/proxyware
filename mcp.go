package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// The MCP stdio transport is newline-delimited JSON-RPC 2.0. No SDK is
// needed: the protocol surface an agent uses here is initialize, ping,
// tools/list and tools/call, all of which are a few lines of encoding/json.
const (
	mcpProtocolVersion = "2025-06-18"
	mcpServerName      = "proxyware"
	mcpMaxLineBytes    = 4 << 20
)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema controlSchema   `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations,omitempty"`
}

type mcpContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpServer struct {
	control *controlServer
	out     io.Writer
	mu      sync.Mutex
}

func newMCPServer(c *controlServer, out io.Writer) *mcpServer {
	return &mcpServer{control: c, out: out}
}

func (m *mcpServer) tools() []mcpTool {
	out := make([]mcpTool, 0, len(m.control.caps))
	for _, c := range m.control.caps {
		out = append(out, mcpTool{
			Name: c.Name, Description: c.Description, InputSchema: c.Schema,
			Annotations: map[string]bool{"readOnlyHint": !c.Mutates},
		})
	}
	return out
}

func (m *mcpServer) handle(req mcpRequest) (any, *mcpError) {
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		version := params.ProtocolVersion
		if version == "" {
			version = mcpProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": mcpServerName, "version": "1"},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": m.tools()}, nil
	case "tools/call":
		var params struct {
			Name      string                     `json:"name"`
			Arguments map[string]json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &mcpError{Code: -32602, Message: "tools/call 参数无效: " + err.Error()}
		}
		if _, ok := m.control.byName[params.Name]; !ok {
			return nil, &mcpError{Code: -32602, Message: "未知工具 " + params.Name}
		}
		if params.Arguments == nil {
			params.Arguments = map[string]json.RawMessage{}
		}
		result, err := m.control.call(params.Name, params.Arguments)
		if err != nil {
			// A tool failure is a successful JSON-RPC response with isError,
			// so the agent sees the message instead of a transport error.
			return map[string]any{
				"content": []mcpContent{{Type: "text", Text: err.Error()}}, "isError": true,
			}, nil
		}
		text, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return nil, &mcpError{Code: -32603, Message: "结果序列化失败: " + err.Error()}
		}
		return map[string]any{
			"content": []mcpContent{{Type: "text", Text: string(text)}}, "isError": false,
		}, nil
	default:
		return nil, &mcpError{Code: -32601, Message: "不支持的方法 " + req.Method}
	}
}

func (m *mcpServer) write(resp mcpResponse) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return json.NewEncoder(m.out).Encode(resp)
}

// runMCP owns stdout for the whole process. Nothing else may write to stdout
// while it is running: one stray log line would corrupt the JSON-RPC stream.
func runMCP(c *controlServer, in io.Reader, out io.Writer) error {
	m := newMCPServer(c, out)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), mcpMaxLineBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req mcpRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := m.write(mcpResponse{
				JSONRPC: "2.0", ID: json.RawMessage("null"),
				Error: &mcpError{Code: -32700, Message: "无法解析请求: " + err.Error()},
			}); err != nil {
				return err
			}
			continue
		}
		// Notifications carry no ID and must never get a response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		result, rpcErr := m.handle(req)
		resp := mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
		if err := m.write(resp); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("读取 MCP 输入失败: %w", err)
	}
	return nil
}
