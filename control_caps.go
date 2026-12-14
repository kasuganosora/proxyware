package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"proxyware/capture"
)

func prop(typ, desc string) controlProperty {
	return controlProperty{Type: typ, Description: desc}
}

func schema(props map[string]controlProperty, required ...string) controlSchema {
	if props == nil {
		props = map[string]controlProperty{}
	}
	return controlSchema{Type: "object", Properties: props, Required: required}
}

var idSchema = map[string]controlProperty{"id": prop("integer", "会话 #ID")}

// controlCapabilities is the shared registry. REST routes are derived from
// Name; MCP tools/list is derived from Name/Description/Schema; both call the
// same Call function through controlServer.call. Nothing here duplicates
// traffic logic that already lives in capture/.
func controlCapabilities() []controlCapability {
	return []controlCapability{
		{
			Name: "status", Description: "代理运行状态、控制面调用计数与能力总数",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.apiStatus(), nil },
		},
		{
			Name: "list_flows", Description: "按结构化查询列出抓包会话，支持 host:/status:/tag: 等语法",
			Schema: schema(map[string]controlProperty{
				"query": prop("string", "结构化筛选查询"), "limit": prop("integer", "最多返回条数，0 = 全部"),
			}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				q, err := argString(a, "query")
				if err != nil {
					return nil, err
				}
				limit, err := argInt(a, "limit")
				if err != nil {
					return nil, err
				}
				rows := capture.FilterRecords(s.store.Snapshot(), q)
				if limit > 0 && len(rows) > limit {
					rows = rows[len(rows)-limit:]
				}
				return map[string]any{"count": len(rows), "flows": rows}, nil
			},
		},
		{
			Name: "get_flow", Description: "按 ID 读取单条会话的完整记录",
			Schema: schema(idSchema, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				return mustRecord(s, a)
			},
		},
		{
			Name: "get_body", Description: "读取会话请求或响应体的解码文本",
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "side": prop("string", "request 或 response"),
			}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				side, err := argString(a, "side")
				if err != nil {
					return nil, err
				}
				request := !strings.EqualFold(strings.TrimSpace(side), "response")
				text, label := r.DisplayBody(request)
				return map[string]any{
					"id": r.ID, "side": map[bool]string{true: "request", false: "response"}[request],
					"encoding": label, "body": text,
					"spooled": s.store.HasSpooledBody(&r),
				}, nil
			},
		},
		{
			Name: "get_frames", Description: "读取 WebSocket 会话的帧列表",
			Schema: schema(idSchema, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": r.ID, "count": len(r.Frames), "frames": r.Frames}, nil
			},
		},
		{
			Name: "get_stats", Description: "会话库汇总统计",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.store.Stats(), nil },
		},
		{
			Name: "get_config", Description: "导出当前配置集快照",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return redactedConfig(s.proxy.Config()), nil
			},
		},
		{
			Name: "get_upstream", Description: "读取上游代理链路与可达性",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				st := s.proxy.Status()
				return map[string]any{
					"upstream": redactedUpstream(st.Upstream), "state": st.UpstreamState,
					"error": redactControlText(st.UpstreamError),
				}, nil
			},
		},
		{
			Name: "get_tun", Description: "读取 TUN 全局捕获状态、规则命中与计数器",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return map[string]any{
					"config": s.proxy.TUN(), "runtime": s.proxy.TUNStatus(),
					"label": capture.TUNStatusLabel(s.proxy.TUNStatus()),
					"stats": s.proxy.Status().TUNStats,
				}, nil
			},
		},
		{
			Name: "get_filter_presets", Description: "读取已保存的筛选预设",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.proxy.FilterPresets(), nil },
		},
		{
			Name: "get_timing", Description: "读取单条会话的 DNS/TCP/TLS/TTFB 分阶段耗时",
			Schema: schema(idSchema, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				return r.Timing, nil
			},
		},
		{
			Name: "get_curl", Description: "把会话转换为 cURL 命令",
			Schema: schema(idSchema, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": r.ID, "curl": r.CurlCommand()}, nil
			},
		},
		{
			Name: "get_snippet", Description: "生成请求代码（curl/python/javascript/go/swift）",
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "language": prop("string", "目标语言"),
			}, "id", "language"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				lang, err := argString(a, "language")
				if err != nil {
					return nil, err
				}
				kind, err := capture.ParseSnippetKind(lang)
				if err != nil {
					return nil, err
				}
				code, err := r.Snippet(kind)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": r.ID, "language": kind, "code": code}, nil
			},
		},
		{
			Name: "diff_flows", Description: "比较两条会话的结构化差异",
			Schema: schema(map[string]controlProperty{
				"left": prop("integer", "左侧会话 #ID"), "right": prop("integer", "右侧会话 #ID"),
			}, "left", "right"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				left, err := argInt(a, "left")
				if err != nil {
					return nil, err
				}
				right, err := argInt(a, "right")
				if err != nil {
					return nil, err
				}
				l, ok := s.store.Get(left)
				if !ok {
					return nil, fmt.Errorf("会话 #%d 不存在", left)
				}
				r, ok := s.store.Get(right)
				if !ok {
					return nil, fmt.Errorf("会话 #%d 不存在", right)
				}
				return map[string]any{"fields": capture.DiffRecords(l, r), "text": capture.DiffText(l, r)}, nil
			},
		},
		{
			Name: "list_rules", Description: "读取按序匹配的改写/阻断/映射规则",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.proxy.Rules.List(), nil },
		},
		{
			Name: "list_breakpoints", Description: "读取断点规则",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return s.proxy.Breakpoints.List(), nil
			},
		},
		{
			Name: "list_pending", Description: "读取正在暂停等待处理的断点会话",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return s.proxy.Breakpoints.PendingList(), nil
			},
		},
		{
			Name: "list_client_certs", Description: "读取 mTLS 客户端证书规则（只含路径）",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.proxy.ClientCerts(), nil },
		},
		{
			Name: "list_ws_rules", Description: "读取 WebSocket 帧注入规则",
			Schema: schema(nil),
			Call:   func(s *controlServer, _ map[string]json.RawMessage) (any, error) { return s.proxy.WSFrameRules(), nil },
		},

		{
			Name: "clear_flows", Description: "清空会话（置顶会话保留）", Mutates: true,
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return map[string]any{"deleted": s.store.Clear()}, nil
			},
		},
		{
			Name: "delete_flows", Description: "按 ID 删除会话", Mutates: true,
			Schema: schema(map[string]controlProperty{"ids": prop("array", "会话 #ID 数组")}, "ids"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				ids, err := argIDs(a, "ids")
				if err != nil {
					return nil, err
				}
				if len(ids) == 0 {
					return nil, fmt.Errorf("ids 不能为空")
				}
				return map[string]any{"deleted": s.store.Delete(ids...)}, nil
			},
		},
		{
			Name: "pin_flow", Description: "置顶或取消置顶会话", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "on": prop("boolean", "true 置顶 / false 取消"),
			}, "id", "on"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argInt(a, "id")
				if err != nil {
					return nil, err
				}
				on, err := argBool(a, "on", true)
				if err != nil {
					return nil, err
				}
				if !s.store.SetPinned(id, on) {
					return nil, fmt.Errorf("会话 #%d 不存在", id)
				}
				return map[string]any{"id": id, "pinned": on}, nil
			},
		},
		{
			Name: "annotate_flow", Description: "给会话写备注与标签", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "note": prop("string", "备注"),
				"tags": prop("array", "标签数组"),
			}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argInt(a, "id")
				if err != nil {
					return nil, err
				}
				note, err := argString(a, "note")
				if err != nil {
					return nil, err
				}
				tags, err := argStrings(a, "tags")
				if err != nil {
					return nil, err
				}
				if !s.store.Annotate(id, note, tags) {
					return nil, fmt.Errorf("会话 #%d 不存在", id)
				}
				return map[string]any{"id": id, "note": note, "tags": tags}, nil
			},
		},
		{
			Name: "tag_flow", Description: "给会话追加一个标签", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "tag": prop("string", "标签"),
			}, "id", "tag"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argInt(a, "id")
				if err != nil {
					return nil, err
				}
				tag, err := argString(a, "tag")
				if err != nil {
					return nil, err
				}
				if !s.store.AddTag(id, tag) {
					return nil, fmt.Errorf("会话 #%d 不存在", id)
				}
				return map[string]any{"id": id, "tag": tag}, nil
			},
		},
		{
			Name: "repeat_flow", Description: "重放指定会话并生成新会话", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "body": prop("string", "覆盖请求体，空 = 用原请求体"),
			}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argInt(a, "id")
				if err != nil {
					return nil, err
				}
				body, err := argString(a, "body")
				if err != nil {
					return nil, err
				}
				var b []byte
				if body != "" {
					b = []byte(body)
				}
				newID, err := s.proxy.ReplayID(id, b)
				if err != nil {
					return nil, err
				}
				return map[string]any{"new_id": newID}, nil
			},
		},
		{
			Name: "repeat_advanced", Description: "按次数/间隔/并发批量重放", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "count": prop("integer", "发送次数"),
				"interval_ms": prop("integer", "间隔毫秒"), "concurrency": prop("integer", "同时在途数"),
			}, "id", "count"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				count, err := argInt(a, "count")
				if err != nil {
					return nil, err
				}
				ms, err := argInt(a, "interval_ms")
				if err != nil {
					return nil, err
				}
				conc, err := argInt(a, "concurrency")
				if err != nil {
					return nil, err
				}
				if conc <= 0 {
					conc = 1
				}
				spec := capture.ReplaySpecFromRecord(r, r.ReqRaw)
				ids, err := s.proxy.ReplayBatch(spec, capture.ReplayBatchOptions{
					Count: count, Interval: time.Duration(ms) * time.Millisecond, Concurrency: conc,
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"ids": ids, "count": len(ids)}, nil
			},
		},
		{
			Name: "compose", Description: "不依赖抓包会话，直接构造并发送请求", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"url": prop("string", "目标绝对 URL"), "method": prop("string", "HTTP 方法，默认 GET"),
				"body": prop("string", "请求体"), "headers": prop("string", "请求头，每行 Key: Value"),
			}, "url"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				url, err := argString(a, "url")
				if err != nil {
					return nil, err
				}
				method, err := argString(a, "method")
				if err != nil {
					return nil, err
				}
				if method == "" {
					method = "GET"
				}
				body, err := argString(a, "body")
				if err != nil {
					return nil, err
				}
				rawHeaders, err := argString(a, "headers")
				if err != nil {
					return nil, err
				}
				var headers []capture.Header
				for _, line := range strings.Split(rawHeaders, "\n") {
					k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
					if ok && strings.TrimSpace(k) != "" {
						headers = append(headers, capture.Header{Key: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
					}
				}
				newID, err := s.proxy.ReplayCustom(capture.ReplaySpec{
					Method: method, URL: url, Headers: headers, Body: []byte(body),
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"new_id": newID}, nil
			},
		},
		{
			Name: "upsert_rule", Description: "新增或更新一条改写/阻断/映射规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"rule": prop("object", "capture.Rule JSON")}, "rule"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := argObject[capture.Rule](a, "rule")
				if err != nil {
					return nil, err
				}
				out, err := s.proxy.Rules.Upsert(r)
				return out, err
			},
		},
		{
			Name: "remove_rule", Description: "删除一条规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"id": prop("string", "规则 ID")}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Rules.Remove(id)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "removed": ok}, nil
			},
		},
		{
			Name: "set_rule_enabled", Description: "启用或停用一条规则", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("string", "规则 ID"), "on": prop("boolean", "启用状态"),
			}, "id", "on"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				on, err := argBool(a, "on", true)
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Rules.SetEnabled(id, on)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "found": ok, "enabled": on}, nil
			},
		},
		{
			Name: "upsert_breakpoint", Description: "新增或更新一条断点规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"rule": prop("object", "capture.BreakpointRule JSON")}, "rule"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := argObject[capture.BreakpointRule](a, "rule")
				if err != nil {
					return nil, err
				}
				out, err := s.proxy.Breakpoints.Upsert(r)
				return out, err
			},
		},
		{
			Name: "remove_breakpoint", Description: "删除一条断点规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"id": prop("string", "断点 ID")}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Breakpoints.Remove(id)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "removed": ok}, nil
			},
		},
		{
			Name: "resolve_breakpoint", Description: "放行或丢弃一个暂停的会话，可顺带编辑响应/请求体", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("string", "暂停 ID"), "action": prop("string", "continue 或 drop"),
				"body": prop("string", "编辑后的内容"), "body_edited": prop("boolean", "是否应用编辑内容"),
			}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				action, err := argString(a, "action")
				if err != nil {
					return nil, err
				}
				if action == "" {
					action = string(capture.BreakContinue)
				}
				if action != string(capture.BreakContinue) && action != string(capture.BreakDrop) {
					return nil, fmt.Errorf("断点动作 %q 无效", action)
				}
				body, err := argString(a, "body")
				if err != nil {
					return nil, err
				}
				edited, err := argBool(a, "body_edited", body != "")
				if err != nil {
					return nil, err
				}
				ok := s.proxy.Breakpoints.Resolve(id, capture.BreakAction(action),
					capture.BreakEdit{Body: []byte(body), BodyEdited: edited})
				return map[string]any{"id": id, "resolved": ok, "action": action}, nil
			},
		},
		{
			Name: "set_tools", Description: "切换无缓存 / 屏蔽 Cookie 网络工具", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"no_caching": prop("boolean", "无缓存"), "block_cookies": prop("boolean", "屏蔽 Cookie"),
			}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				noCache, err := argBool(a, "no_caching", s.proxy.NoCaching())
				if err != nil {
					return nil, err
				}
				blockCookies, err := argBool(a, "block_cookies", s.proxy.BlockCookies())
				if err != nil {
					return nil, err
				}
				s.proxy.SetTools(noCache, blockCookies)
				return map[string]any{"tools": s.proxy.Tools()}, nil
			},
		},
		{
			Name: "set_throttle", Description: "设置客户端延迟与带宽节流", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"latency_ms": prop("integer", "延迟毫秒"), "bytes_per_second": prop("integer", "带宽 B/s，0 = 不限"),
			}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				ms, err := argInt(a, "latency_ms")
				if err != nil {
					return nil, err
				}
				rate, err := argInt(a, "bytes_per_second")
				if err != nil {
					return nil, err
				}
				t := capture.Throttle{Latency: time.Duration(ms) * time.Millisecond, BytesPerSecond: rate}
				if err := s.proxy.SetThrottle(t); err != nil {
					return nil, err
				}
				return s.proxy.Throttle(), nil
			},
		},
		{
			Name: "set_config", Description: "原子应用一份配置集（失败自动回滚）", Mutates: true,
			Schema: schema(map[string]controlProperty{"config": prop("object", "capture.ProxyConfig JSON")}, "config"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				cfg, err := argObject[capture.ProxyConfig](a, "config")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.ApplyConfig(cfg); err != nil {
					return nil, err
				}
				return redactedConfig(s.proxy.Config()), nil
			},
		},
		{
			Name: "set_mitm_scope", Description: "设置 HTTPS 解密的允许/绕过主机范围", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"allow": prop("array", "仅解密的主机"), "bypass": prop("array", "始终透传的主机"),
			}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				allow, err := argStrings(a, "allow")
				if err != nil {
					return nil, err
				}
				bypass, err := argStrings(a, "bypass")
				if err != nil {
					return nil, err
				}
				s.proxy.SetMITMHosts(allow, bypass)
				a2, b2 := s.proxy.MITMHosts()
				return map[string]any{"allow": a2, "bypass": b2}, nil
			},
		},
		{
			Name: "set_client_certs", Description: "安装 mTLS 客户端证书规则（只含文件路径）", Mutates: true,
			Schema: schema(map[string]controlProperty{"rules": prop("array", "capture.ClientCertRule 数组")}, "rules"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rules, err := argObject[[]capture.ClientCertRule](a, "rules")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.SetClientCerts(rules); err != nil {
					return nil, err
				}
				return s.proxy.ClientCerts(), nil
			},
		},
		{
			Name: "set_ws_frame_rules", Description: "安装 WebSocket 帧注入规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"rules": prop("array", "capture.WSFrameRule 数组")}, "rules"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rules, err := argObject[[]capture.WSFrameRule](a, "rules")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.SetWSFrameRules(rules); err != nil {
					return nil, err
				}
				return s.proxy.WSFrameRules(), nil
			},
		},
		{
			Name: "inject_ws_frame", Description: "向活跃的 WebSocket 会话即时注入一帧", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "direction": prop("string", "client 或 server"),
				"payload": prop("string", "帧内容"),
			}, "id", "direction", "payload"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argInt(a, "id")
				if err != nil {
					return nil, err
				}
				dir, err := argString(a, "direction")
				if err != nil {
					return nil, err
				}
				payload, err := argString(a, "payload")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.InjectWSFrame(id, dir, payload); err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "direction": dir, "sent": true}, nil
			},
		},
		{
			Name: "set_upstream", Description: "设置外部上游代理链路", Mutates: true,
			Schema: schema(map[string]controlProperty{"upstream": prop("object", "capture.UpstreamConfig JSON")}, "upstream"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				cfg, err := argObject[capture.UpstreamConfig](a, "upstream")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.SetUpstream(cfg); err != nil {
					return nil, err
				}
				return redactedUpstream(s.proxy.Upstream()), nil
			},
		},
		{
			Name: "get_script_guide", Description: "读取 JS 规则引擎的 ctx API、钩子与沙箱约束说明",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return map[string]any{"guide": capture.ScriptGuide()}, nil
			},
		},
		{
			Name: "list_scripts", Description: "读取按序执行的 JS 脚本规则",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return map[string]any{"count": len(s.proxy.Scripts.List()), "scripts": s.proxy.Scripts.List()}, nil
			},
		},
		{
			Name: "get_script_status", Description: "读取脚本运行次数、错误数、mock 次数与最后错误",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return s.proxy.Scripts.Stats(), nil
			},
		},
		{
			Name: "get_script_logs", Description: "读取脚本 console 日志与运行时错误（有界环形缓冲）",
			Schema: schema(map[string]controlProperty{"limit": prop("integer", "最多返回最近多少条，0 = 全部")}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				limit, err := argInt(a, "limit")
				if err != nil {
					return nil, err
				}
				logs := s.proxy.Scripts.Logs()
				if limit > 0 && len(logs) > limit {
					logs = logs[len(logs)-limit:]
				}
				return map[string]any{"count": len(logs), "logs": logs}, nil
			},
		},
		{
			Name: "set_script", Description: "新增或更新一条 JS 脚本规则（安装时做语法校验）", Mutates: true,
			Schema: schema(map[string]controlProperty{"script": prop("object", "capture.ScriptRule JSON")}, "script"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rule, err := argObject[capture.ScriptRule](a, "script")
				if err != nil {
					return nil, err
				}
				out, err := s.proxy.Scripts.Upsert(rule)
				if err != nil {
					return nil, err
				}
				return out, nil
			},
		},
		{
			Name: "set_scripts", Description: "整体替换 JS 脚本列表（整体校验，失败不改动）", Mutates: true,
			Schema: schema(map[string]controlProperty{"scripts": prop("array", "capture.ScriptRule 数组")}, "scripts"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rules, err := argObject[[]capture.ScriptRule](a, "scripts")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.Scripts.Replace(rules); err != nil {
					return nil, err
				}
				return s.proxy.Scripts.List(), nil
			},
		},
		{
			Name: "remove_script", Description: "按 ID 删除一条 JS 脚本规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"id": prop("string", "脚本规则 ID")}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Scripts.Remove(id)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "removed": ok}, nil
			},
		},
		{
			Name: "set_script_enabled", Description: "启用或停用一条 JS 脚本规则", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("string", "脚本规则 ID"), "enabled": prop("boolean", "是否启用"),
			}, "id", "enabled"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				on, err := argBool(a, "enabled", false)
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Scripts.SetEnabled(id, on)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "enabled": on, "found": ok}, nil
			},
		},
		{
			Name: "list_mocks", Description: "读取声明式 Mock 规则与累计命中数",
			Schema: schema(nil),
			Call: func(s *controlServer, _ map[string]json.RawMessage) (any, error) {
				return map[string]any{
					"count": len(s.proxy.Mocks.List()), "mocks": s.proxy.Mocks.List(),
					"hits": s.proxy.Mocks.Hits(),
				}, nil
			},
		},
		{
			Name: "set_mock", Description: "新增或更新一条声明式 Mock 规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"mock": prop("object", "capture.MockRule JSON")}, "mock"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rule, err := argObject[capture.MockRule](a, "mock")
				if err != nil {
					return nil, err
				}
				out, err := s.proxy.Mocks.Upsert(rule)
				if err != nil {
					return nil, err
				}
				return out, nil
			},
		},
		{
			Name: "set_mocks", Description: "整体替换 Mock 规则列表（整体校验，失败不改动）", Mutates: true,
			Schema: schema(map[string]controlProperty{"mocks": prop("array", "capture.MockRule 数组")}, "mocks"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				rules, err := argObject[[]capture.MockRule](a, "mocks")
				if err != nil {
					return nil, err
				}
				if err := s.proxy.Mocks.Replace(rules); err != nil {
					return nil, err
				}
				return s.proxy.Mocks.List(), nil
			},
		},
		{
			Name: "remove_mock", Description: "按 ID 删除一条 Mock 规则", Mutates: true,
			Schema: schema(map[string]controlProperty{"id": prop("string", "Mock 规则 ID")}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Mocks.Remove(id)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "removed": ok}, nil
			},
		},
		{
			Name: "set_mock_enabled", Description: "启用或停用一条 Mock 规则", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("string", "Mock 规则 ID"), "enabled": prop("boolean", "是否启用"),
			}, "id", "enabled"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				id, err := argString(a, "id")
				if err != nil {
					return nil, err
				}
				on, err := argBool(a, "enabled", false)
				if err != nil {
					return nil, err
				}
				ok, err := s.proxy.Mocks.SetEnabled(id, on)
				if err != nil {
					return nil, err
				}
				return map[string]any{"id": id, "enabled": on, "found": ok}, nil
			},
		},
		{
			Name: "mock_from_flow", Description: "把一条抓包会话的响应转成 Mock 规则", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"id": prop("integer", "会话 #ID"), "name": prop("string", "规则名称"),
			}, "id"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				r, err := mustRecord(s, a)
				if err != nil {
					return nil, err
				}
				name, err := argString(a, "name")
				if err != nil {
					return nil, err
				}
				out, err := s.proxy.Mocks.Upsert(capture.MockFromRecord(&r, name))
				if err != nil {
					return nil, err
				}
				return out, nil
			},
		},
		{
			Name: "build_postman", Description: "从抓包会话整理出 Postman v2.1 接口文档（返回集合 JSON）",
			Schema: schema(map[string]controlProperty{
				"name": prop("string", "集合名称"), "host": prop("string", "只整理包含该字符串的主机"),
				"ids": prop("array", "会话 #ID 数组"), "include_static": prop("boolean", "保留静态资源"),
				"raw_paths": prop("boolean", "不做路径参数化"), "max_examples": prop("integer", "每接口响应示例数"),
			}),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				opts, err := postmanOptionsFromArgs(a)
				if err != nil {
					return nil, err
				}
				doc, st := capture.BuildPostmanCollection(s.store.Snapshot(), opts)
				return map[string]any{"collection": doc, "summary": st}, nil
			},
		},
		{
			Name: "export_postman", Description: "把整理好的 Postman v2.1 接口文档写入文件", Mutates: true,
			Schema: schema(map[string]controlProperty{
				"path": prop("string", "输出文件路径"), "name": prop("string", "集合名称"),
				"host": prop("string", "只整理包含该字符串的主机"),
				"ids":  prop("array", "会话 #ID 数组"), "include_static": prop("boolean", "保留静态资源"),
				"raw_paths": prop("boolean", "不做路径参数化"), "max_examples": prop("integer", "每接口响应示例数"),
			}, "path"),
			Call: func(s *controlServer, a map[string]json.RawMessage) (any, error) {
				path, err := argString(a, "path")
				if err != nil {
					return nil, err
				}
				if strings.TrimSpace(path) == "" {
					return nil, fmt.Errorf("参数 path 不能为空")
				}
				opts, err := postmanOptionsFromArgs(a)
				if err != nil {
					return nil, err
				}
				st, err := s.store.ExportPostman(path, opts)
				if err != nil {
					return nil, err
				}
				return map[string]any{"path": path, "summary": st}, nil
			},
		},
	}
}
