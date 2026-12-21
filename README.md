# fu-corplink

飞连（CorpLink）企业 VPN 的 **self-hosted Web 控制面板**，将企业内网封装成一个本地 **HTTP / SOCKS5 混合代理端口（默认 `8989`）**，并提供 **Mihomo / Bowel 订阅端点（`/api/sub`）**，方便与本机代理软件无缝配合做内网分流。

> 非官方第三方实现，与飞连官方无关；协议参考 [PinkD/corplink-rs](https://github.com/PinkD/corplink-rs)。

---

## 工作原理（简述）

- **全用户态数据面**：基于 `wireguard-go` + `gVisor netstack` 在用户空间跑 WireGuard 隧道，**不创建系统 TUN、不改宿主机路由表**，因此可以无特权跑在 Docker / OrbStack 里，也不会和本机其它代理软件抢系统路由。
- **Web 控制面 + 常驻混合代理**：`6151` 端口提供 Web 控制台与 REST API（前端 `go:embed` 进单二进制）；`8989` 端口常驻监听 HTTP CONNECT / HTTP forward / SOCKS5，已登录状态下首条请求自动建连。
- **隧道自愈**：针对飞连网关定期切断数据面与偶发 TCP `EOF`，后台使用临时密钥对执行 make-before-break 主动换链，并在活跃传输 `EOF` 时立刻切链、拨号时遇换链即刻重试，尽量对上层代理软件透明。

---

## 快速启动

### Docker Compose / OrbStack（推荐）

```bash
git clone https://github.com/taotao7/fu-corplink.git
cd fu-corplink
docker compose up -d --build
```

常用命令：`docker compose logs -f` 查看日志、`docker compose up -d --build` 更新重启、`docker compose down` 停止（数据卷 `fu-corplink-data` 会保留配置与登录态）。

### 从源码直跑

前端产物已内置在仓库，只需 Go >= 1.23：

```bash
cd web
go build -trimpath -o corplink-web ./cmd/corplink-web
./corplink-web --listen 127.0.0.1:6151 ./config.json
```

启动后打开 **<http://127.0.0.1:6151>** → 输入企业代号 → 完成登录（密码/LDAP、邮箱验证码或 SSO，按需填 2FA）即可使用。

---

## 配合本地代理软件使用（核心用法）

当你本机同时开着 **Bowel、Mihomo、Clash Verge、Stash 或 Surge（尤其是 TUN 模式）** 时，推荐把 `fu-corplink` 作为企业内网的出口代理接入，实现：**外网走机场、企业内网自动走飞连、互不抢路由**。

```
浏览器 / 终端 ──▶ 本地代理软件 (TUN / 系统代理)
                    ├── 企业内网域名 ──▶ 飞连内网路由组 ──▶ fu-corplink (:8989) ──▶ 企业内网
                    └── 其它流量     ──▶ 常规路由组 / 直连
                                            ▲
                     fu-corplink 出站 (upstream_proxy) ──▶ 本地代理混合端口 (:7899 / :7890)
```

### 第一步：给 `fu-corplink` 配置上游代理（避免被 TUN 抢路由）

系统级 TUN 会接管整机出站流量，若不配置 `upstream_proxy`，`fu-corplink` 自身的握手和隧道流量会被 TUN 干扰导致频繁断流。

1. 在本地代理软件中开启 **Allow LAN（允许局域网连接）**（Docker / OrbStack 容器需要通过宿主机混合端口访问）。
2. 打开 `fu-corplink` 控制台（<http://127.0.0.1:6151>）→ 右上角 **设置**，配置以下三项并保存：
   - **路由模式 (`route_mode`)**：选 **`full`**（很多企业下发的 `split` 路由不全，易报 `no route to host`）。
   - **WireGuard 协议 (`force_protocol`)**：选 **`tcp`**（HTTP 上游代理不支持 UDP）。
   - **上游代理 (`upstream_proxy`)**：按你使用的代理软件和运行方式填写：

| 本地代理软件 | 默认混合端口 | Docker / OrbStack 填法 | 本机源码直跑填法 |
| --- | --- | --- | --- |
| **Bowel** | `7899` | `http://host.docker.internal:7899` | `http://127.0.0.1:7899` |
| **Clash / Mihomo / Stash** | `7890` | `http://host.docker.internal:7890` | `http://127.0.0.1:7890` |
| **Surge** | `6152` | `http://host.docker.internal:6152` | `http://127.0.0.1:6152` |

> Linux 原生 Docker 如用 `docker run`，加上 `--add-host host.docker.internal:host-gateway`（`docker-compose.yml` 已内置）。未开其它代理软件时，`upstream_proxy` 留空即可。

### 第二步：在本地代理软件里配置控制面与网关出站

查看 `fu-corplink` 日志可确认当前连接的飞连网关 IP：

```bash
docker compose logs | grep 'wireguard config:' | tail -n 1
# 例：wireguard config: node_id=2840 protocol=1 endpoint=47.89.x.x:80 ...
```

- **国内飞连控制面直连**：将 `feilian.cn` 加入直连规则（Bowel 中加入「开发者网络 `devNetExtra`」），让登录与节点列表接口走直连。
- **飞连 VPN 网关 IP 按地域处理**：
  - **国内网关 IP**：加入直连规则（`IP-CIDR,<gateway-ip>/32,no-resolve → DIRECT`）。
  - **海外网关 IP（特别是走 TCP 80 端口的海外节点）**：**不要**直连（跨境裸 WG-over-TCP 走 80 端口容易被限速或中途 `unexpected EOF` 断流），应保持经 `upstream_proxy` 走代理出站，并确保所选上游节点稳定低丢包（若默认组节点频繁超时，可将网关 IP 单独指向一条稳定节点）。

### 第三步：接入订阅并配置内网分流（Bowel / Mihomo / Clash）

`fu-corplink` 提供标准 `proxy-provider` 订阅接口：

```text
http://127.0.0.1:6151/api/sub
```

常用查询参数：`?host=<IP>&port=8989`（跨机访问时覆盖地址）、`?token=<sub_token>`（开启 `admin_auth_enabled` 时免 cookie 拉取）。也支持通过配置项 `sub_export_path` 自动导出本地 YAML 文件。

**推荐接入方式（以 Bowel 为例，Mihomo / Clash 同理）：**

1. **添加 Provider**：新建名为 `corplink` 的 HTTP Provider，订阅地址填 `http://127.0.0.1:6151/api/sub`。订阅内包含 `飞连 · 自动优选`（走主隧道）及各单独节点（通过用户名 `corplink-node-<id>` 按需建连）。
2. **新建「飞连内网」路由组**：
   - 仅绑定 `corplink` Provider，默认选 `飞连 · 自动优选`；
   - 将企业内网域名 / 网段规则指向该路由组，并将其排在 `direct` 分组**之上**。
3. **防止路由环路（必做）**：
   - 在其它所有常规分组（`default` / `ai` / `media` / `dev` 等）中排除 `corplink` Provider（`exceptProviders: ["corplink"]`），防止 `fu-corplink` 经 `upstream_proxy` 送回本地代理的出站流量再次落入飞连节点形成死循环。
4. **配置测活 URL 与 Fake-IP**：
   - 将「飞连内网」的测活站点改为**隧道内真正可达的内网地址**（如公司内部系统首页），避免用 `gstatic.com` 或不可达地址导致状态栏报红；
   - **不要**把企业内网域名加入 `fakeIpFilter`——保留 Fake-IP 可让代理软件把原始域名发给 `fu-corplink` SOCKS5，在隧道内由企业私有 DNS 正确解析。

**Mihomo / Clash YAML 片段参考：**

```yaml
proxy-providers:
  corplink:
    type: http
    url: http://127.0.0.1:6151/api/sub
    interval: 3600
    path: ./providers/corplink.yaml

proxy-groups:
  - name: 飞连内网
    type: select
    use: [corplink]

rules:
  - DOMAIN-SUFFIX,feilian.cn,DIRECT
  - DOMAIN-SUFFIX,internal.example.com,飞连内网
```

### 不走本地代理软件：直接用 `:8989`

```bash
# SOCKS5（推荐 socks5h 让内网域名走隧道内 DNS）
curl --socks5-hostname 127.0.0.1:8989 https://internal.example.com/

# HTTP CONNECT
curl --proxy http://127.0.0.1:8989 https://internal.example.com/

# 指定飞连节点 ID（未开启 proxy_auth_enabled；开启后为 <user>+corplink-node-<id>:<pass>）
curl --socks5-hostname corplink-node-123:corplink@127.0.0.1:8989 https://internal.example.com/
```

也可在终端设置 `ALL_PROXY=socks5h://127.0.0.1:8989`，或在浏览器用 SwitchyOmega / ZeroOmega 按内网域名走 `SOCKS5 127.0.0.1:8989`。

---

## 注意事项与快速排障

- **单账号只跑一个实例（重要）**：不要同时在多台机器或容器里运行同一个飞连账号（或拷贝同一份 `config.json`），否则多处会周期性互相踢线。若日志出现 `another CorpLink client may be sharing this account/device_id`，停掉其它重复实例即可。
- **改配置请走控制台或 `POST /api/config`**：运行时不要直接手改 `config.json`（断开/重连时内存状态会回写覆盖），仅停机时手动编辑有效。
- **对外暴露请开鉴权**：Docker 默认绑定 `0.0.0.0:6151` 和 `0.0.0.0:8989`，对局域网或公网开放前务必在配置中开启 `admin_auth_enabled` 与 `proxy_auth_enabled`。配置目录含 `device_id`、WireGuard 私钥和登录 cookie，请妥善保管。

| 常见现象 | 排查要点 |
| --- | --- |
| 内网页面间歇卡顿、大资源中途断开 | 查日志是否频繁 `closed: EOF`（多实例互踢）或 `unexpected EOF`（海外 80 端口网关被误设了直连） |
| 突然断连数分钟、`dns probe ... deadline exceeded` | 本地代理的默认/上游节点不稳定导致 `upstream_proxy` 超时，切一条稳定节点 |
| 内网报 `502` 或 `no route to host` | 将设置里的 `route_mode` 改为 `full` 后重连 |
| 连上几秒就断、关掉本地代理软件就好 | 未配置 `upstream_proxy` 或未开 Allow LAN，按上文第一步配置并选 `force_protocol=tcp` |
| Bowel「飞连内网」状态一直报红 | 把该路由组的测活 URL 改成隧道内真实可达的内网地址 |

---

## 配置与开发参考

- 完整配置字段示例见 [config.example.json](config.example.json)，内部代码结构与协议细节见 [AGENTS.md](AGENTS.md)。
- 本地构建与测试：
  ```bash
  cd web/ui && npm run build
  cd .. && go build ./... && go test ./... && go vet ./...
  ```

## License

[MIT](LICENSE)
