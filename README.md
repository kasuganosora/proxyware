# Proxyware

一个跑在本机的抓包调试代理：看请求、改请求、Mock 响应，还能把抓到的流量整理成接口文档。

有四种用法，内核是同一套：

| 用法 | 怎么开 | 适合 |
| --- | --- | --- |
| 图形界面 | `proxyware` | 日常调试，Proxyman 风格列表 |
| 命令行 | `proxyware -check ...` | 脚本化、批处理、导出文件 |
| REST 控制 API | `proxyware -api-addr 127.0.0.1:8899` | 用 curl / 程序控制代理 |
| MCP | `proxyware -mcp` | 让 AI 助手直接查流量、改规则 |

## 快速开始

需要 Go 1.26 以上。

```sh
go build -o proxyware .
./proxyware                      # 打开 GUI，代理监听 127.0.0.1:8888
./proxyware -check               # 不开窗：跑一次自测并打印抓包表
./proxyware -headless            # 不开窗：只跑代理，Ctrl+C 退出
./proxyware -h                   # 看全部参数
```

把浏览器或系统代理设成 `http://127.0.0.1:8888`，就能在界面里看到请求。
要看 HTTPS 明文，加 `-mitm` 并先信任本地 CA 证书；`-setup-guide` 会打印
CA 下载页和 PAC 地址，`-apply-system-proxy` 可以自动设置系统代理。

抓包记录可以存下来复用：

```sh
./proxyware -autosave -session-file sessions.json     # 抓包时自动保存
./proxyware -check -import sessions.json              # 下次加载进来
```

---

## 一、JS 脚本规则引擎

写 JavaScript 改写请求和响应，语法错误在安装时就拒绝，运行出错只记日志、**放行原流量**。

**1）建一个 `scripts.json`**（数组，最多 32 条）：

```json
[
  {
    "id": "script-1",
    "name": "加个调试头",
    "enabled": true,
    "match": { "host": "example.com", "path": "/api/*" },
    "source": "function onRequest(ctx) { ctx.setHeader('X-Debug', '1'); }"
  }
]
```

**2）挂上去跑：**

```sh
./proxyware -scripts scripts.json -headless
./proxyware -script-guide          # 打印完整的 ctx API、示例和约束
```

`source` 里可以定义 `onRequest(ctx)` 和 `onResponse(ctx)`，按数组顺序执行。
常用的 `ctx` 能力：

| 阶段 | 能做的事 |
| --- | --- |
| 读 | `ctx.method` `ctx.host` `ctx.path` `ctx.url` `ctx.headers` `ctx.requestBody`；响应阶段另有 `ctx.status` `ctx.responseBody` |
| 改请求 | `ctx.setHeader` / `ctx.delHeader` / `ctx.setMethod` / `ctx.setPath` / `ctx.setRequestBody` |
| 改响应 | `ctx.setRespHeader` / `ctx.delRespHeader` / `ctx.setStatus` / `ctx.setResponseBody` |
| 直接造假响应 | `ctx.mock({ status: 200, body: { ok: true } })` |
| 打日志 | `ctx.log('...')` 或 `console.log` |

脚本是**沙箱**：没有网络、文件、`require`。源码 ≤ 64KB，单钩子默认 100ms
超时（`timeout_ms` 可调，上限 2000ms）；请求/响应体超过 16KB 捕获预览时不允许改写，
避免把真实流量悄悄截断。日志可在控制面 `/api/get_script_logs` 查看。

执行顺序：**声明式规则 → JS 脚本 → 声明式 Mock → 网络工具 → 断点**。

---

## 二、Mock 系统

不写 JS 也能直接造假响应，还能从一条真实抓包一键生成。

**1）建 `mocks.json`**（数组，最多 64 条）：

```json
[
  {
    "id": "mock-1",
    "name": "用户列表",
    "enabled": true,
    "match": { "host": "example.com", "path": "/api/users", "method": "GET" },
    "status": 200,
    "content_type": "application/json",
    "body": "{\"users\":[],\"host\":\"{{host}}\"}",
    "template": true,
    "delay_ms": 0
  }
]
```

- `body` 或 `file_path` 至少给一个；`file_path` 指向的文件**每次命中都重新读**，改完不用重启。
- `template: true` 时可用 `{{host}}` `{{path}}` `{{method}}` `{{url}}`
  `{{query.NAME}}` `{{header.NAME}}` `{{timestamp}}` `{{uuid}}`，能写在
  body、content_type、头值、file_path 里。
- `match` 和规则系统共用一套条件；CONNECT 隧道也能被 Mock 短路。

**2）跑起来：**

```sh
./proxyware -scripts scripts.json -mocks mocks.json -headless
```

**从抓包生成**：GUI 里用控制面能力 `mock_from_flow`（或 `POST /api/mock_from_flow`
传 `{"id": 会话号}`），把某条会话的响应连同 host/path/method 一起变成 Mock 规则。
二进制或超长响应会自动走落盘文件，不会生成乱码。

脚本和 Mock 都会记进抓包会话（`ScriptHits` / `MockHit`），方便区分"这是真服务器回的
还是我造的"。

---

## 三、把抓包整理成接口文档（Postman 格式）

抓完包，一条命令生成 **Postman Collection v2.1**，直接导入 Postman 用：

```sh
./proxyware -check -import sessions.json \
  -postman api.postman_collection.json
```

只想整理已有会话、不想再跑一次自测请求，加 `-no-selftest`。

可选参数：

| 参数 | 作用 |
| --- | --- |
| `-postman-host example.com` | 只整理某个主机 |
| `-postman-examples 3` | 每个接口附几个真实响应示例（默认 2，上限 5） |
| `-postman-raw-paths` | 不做路径参数化 |
| `-postman-static` | 保留 js/css/图片等静态资源 |

生成的是**接口文档模板**，不是流量流水账：

- 按主机分文件夹，`方法 + 路径` 相同的请求合并成一个接口；
- `/users/42`、UUID、长十六进制段自动变成 `:id` / `:uuid` / `:hash`，
  并带上抓包里的示例值；
- 每个接口有真实请求头、Query、Body 样例和响应示例，描述里写清抓包次数、状态码分布；
- 凭据类头和 JSON 字段（`Authorization`、`password`、`token`…）替换成 `{{变量}}`，
  变量统一登记在集合的 `variable` 里，导入后填值即可；
- 每个主机一个 `{{baseUrl}}` 变量，静态资源和 CONNECT 默认排除。

其它入口：GUI 代码视图的「导出 Postman」按钮、`POST /api/build_postman`（直接返回集合
JSON）、`POST /api/export_postman`（写文件），以及 MCP 的 `build_postman` 工具。

> `-postman` 系列参数必须配合 `-check`，忘了加会直接报错而不是悄悄什么都不做。

---

## 控制 API 与 MCP

控制面是**能力表驱动**的一份清单：REST 的 `/api/<能力名>` 和 MCP 的 tool 都从
同一张表生成，不会出现"接口有、MCP 没有"的情况。

```sh
./proxyware -headless -api-addr 127.0.0.1:8899 -api-token your-token

curl -H 'Authorization: Bearer your-token' \
  http://127.0.0.1:8899/api/capabilities        # 列出全部能力及参数说明
curl -H 'Authorization: Bearer your-token' \
  http://127.0.0.1:8899/api/list_mocks          # 读：GET 也可
curl -X POST -H 'Authorization: Bearer your-token' \
  -H 'Content-Type: application/json' \
  -d '{"mock":{"name":"demo","enabled":true,"status":200,"body":"ok"}}' \
  http://127.0.0.1:8899/api/set_mock            # 写：返回 {result, ...}
```

- 控制 API 默认关闭，开启后只绑回环地址；建议设 `-api-token`。
- 与脚本/Mock/文档有关的能力：`get_script_guide`、`list_scripts`、
  `get_script_status`、`get_script_logs`、`set_script(s)`、`remove_script`、
  `set_script_enabled`、`list_mocks`、`set_mock(s)`、`remove_mock`、
  `set_mock_enabled`、`mock_from_flow`、`build_postman`、`export_postman`。

MCP 模式走 stdio（JSON-RPC 2.0），**stdout 专供协议输出**，日志走 stderr：

```sh
./proxyware -mcp        # 交给支持 MCP 的客户端配置成 stdio server
```

---

## 图形界面里的位置

- 代码视图（Copy as …）上方：「导出 Postman」「脚本 / Mock」两个按钮；
- 「脚本 / Mock」打开一个 JSON 编辑器，内容形如
  `{"scripts":[...],"mocks":[]}`；保存时**整体校验**，两份列表要么都装上、
  要么都不动，不会留下半更新状态；
- 配置集（`-import-config` / `-export-config`）里也带 `scripts` 和 `mocks` 字段，
  不写该字段就不会清掉命令行装好的规则。

---

## 开发

```sh
go test ./...            # 含内核边界审计与控制面能力契约
go test -race ./...
make cross               # 五平台交叉构建
```

代码分层：`capture/` 是内核（代理、规则、脚本、Mock、文档生成），`panel/` 是 GUI，
根目录是 CLI、REST 控制面和 MCP。

## 限制

- JS 沙箱无网络/文件访问，钩子超时即中断并记日志；
- 超过 16KB 的请求/响应体不参与脚本改写（仍完整转发与抓包）；
- 接口文档默认排除静态资源和 CONNECT，脱敏按字段名判断，交给别人前建议再扫一眼；
- MCP 模式独占 stdout，别和需要打印到 stdout 的其它模式混用。
