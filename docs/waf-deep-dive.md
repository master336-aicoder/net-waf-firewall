# WAF 深度科普：从 HTTP 解析、规则引擎到一次可回滚的生产落地

> **文章类型**：深度技术科普 + 实施手册
> **适用读者**：Linux 运维工程师、SRE、安全工程师、后端开发
> **环境基线**：Ubuntu 22.04/24.04/26.04 LTS、Debian 12/13、Rocky Linux 8/9、AlmaLinux 8/9、Nginx 主线版 + libModSecurity v3
> **版本核实日期**：2026-12-03（版本信息来自 ModSecurity 与 OWASP CRS 官方文档，见文末参考）
> **配套代码**：本仓库 `config/`、`scripts/`、`docker/` 下的配置与脚本均可直接使用

---

## 目录

- [0. 写在前面：本文想回答的三个问题](#0-写在前面本文想回答的三个问题)
- [1. 概念与边界：WAF 到底是什么](#1-概念与边界waf-到底是什么)
- [2. 原理篇（一）：WAF 看到的 HTTP，不是你以为的 HTTP](#2-原理篇一waf-看到的-http不是你以为的-http)
- [3. 原理篇（二）：检测引擎如何判定这是攻击](#3-原理篇二检测引擎如何判定这是攻击)
- [4. 原理篇（三）：WAF 为什么会被绕过](#4-原理篇三waf-为什么会被绕过)
- [5. 方案选型：什么时候不该自建 WAF](#5-方案选型什么时候不该自建-waf)
- [6. 实施篇：一次可回滚的生产落地](#6-实施篇一次可回滚的生产落地)
- [7. 规则编写实战：5 条可直接用的规则](#7-规则编写实战5-条可直接用的规则)
- [8. 运维手册与排障 FAQ](#8-运维手册与排障-faq)
- [9. 安全边界与合规](#9-安全边界与合规)
- [10. 总结与参考](#10-总结与参考)

---

## 0. 写在前面：本文想回答的三个问题

网上关于 WAF 的文章，大多止步于「装好 ModSecurity，加载 CRS，看到 403 就成功了」。这类教程能跑通实验环境，却解释不了生产环境里真正让人头疼的问题：

1. **可见性问题**：为什么明明配了规则，攻击却没被拦？WAF 到底「看得到」请求的哪一部分？
2. **判定问题**：一条规则凭什么说某个参数是 SQL 注入？正则匹配和语义分析差在哪？异常评分为什么比直接 deny 更适合生产？
3. **绕过问题**：为什么 `%2527`、`?id=1&id=2`、`Content-Type: text/plain` 这类花招能穿过去？根因是什么？

以及一个工程问题：**把 WAF 串进生产链路，怎样做到不影响业务、出事能秒级回滚？**

本文按「概念边界 → 解析原理 → 检测原理 → 绕过原理 → 选型 → 可回滚实施 → 调优运维」的顺序展开。所有命令区分 **Debian 系** 与 **RHEL 系**，所有配置改动都给出验证命令和回滚方案。

### 0.1 版本基线（2026-12-03 核实）

| 组件 | 当前版本 | 说明 |
| --- | --- | --- |
| libModSecurity v3 | **3.0.17**（2026-09-30） | Nginx/Apache 的连接器都依赖这个库；同期 ModSecurity v2 为 2.9.15 |
| ModSecurity-nginx connector | **v1.0.4** | 发行版仓库多为 1.0.3；master 分支有 1.0.5 预发布 |
| OWASP CRS | **4.30.0** stable / **4.25.2 LTS** | CRS 3.3.x 已 EOL，不要再用于新部署 |
| OWASP Coraza | 3.8.1 | Go 实现的 SecLang 兼容引擎，适合 Caddy/HAProxy/Envoy |
| BunkerWeb | 1.6.17 | 开箱即用的 Nginx + ModSecurity + CRS 发行版，带 UI |

> **为什么强调版本**：CRS 4 相对 3.3 是架构级重构（插件架构、插件化应用排除包、`blocking_paranoia_level` / `detection_paranoia_level` 拆分、`crs-setup.conf` 变量重命名）。**不要把 CRS 3 的 `crs-setup.conf` 直接套到 CRS 4 上**，这是升级后规则「部分失效」或「大量误报」的头号原因。

---

## 1. 概念与边界：WAF 到底是什么

### 1.1 一句话定义

**WAF（Web Application Firewall，Web 应用防火墙）是工作在 OSI 应用层（L7）、以 HTTP/HTTPS 会话的语义内容为检测对象，对 Web 请求与响应进行解析、检测、拦截与审计的安全控制点。**

这句话里有三个关键词：

- **L7**：它不关心 IP 和端口之外的东西，它关心的是 `GET /api/order?id=1' OR '1'='1` 里那个单引号。
- **语义内容**：它必须理解 URL、Header、Cookie、Body、参数、编码、multipart、JSON，而不只是看字节流。
- **检测 + 拦截 + 审计**：能看、能判、能拦、能留证，四者缺一就不是完整的 WAF。

一句话记住它与传统防火墙的区别：

> **网络防火墙看「谁在连谁」，WAF 看「连上之后说了什么」。**

### 1.2 与相邻产品的边界

| 产品 | 工作层级 | 主要检测对象 | 能否解密 HTTPS | 典型动作 | 结构性盲区 |
| --- | --- | --- | --- | --- | --- |
| 传统网络防火墙 / ACL | L3/L4 | 五元组（源/目的 IP、端口、协议、TCP 标志） | 否 | accept/drop | 完全看不到 HTTP 内容 |
| NGFW / IPS | L3–L7（浅层） | 协议识别、特征库、入侵特征 | 通常否 | drop / reset | 深度 HTTP 语义、业务上下文 |
| **WAF** | **L7（HTTP 语义）** | **URL/Header/Body/参数/响应体** | **必须能（TLS 终止）** | **403 / challenge / log / redirect** | **业务逻辑漏洞、加密且未终止的流量** |
| IDS（旁路） | L7 | 全流量镜像 | 否 | 仅告警 | 无法阻断 |
| API 网关 | L7 | 路由、认证、限流、Schema 校验 | 是 | 401/429/路由 | 通用攻击特征库较弱 |
| RASP | 应用进程内 | 函数调用栈、SQL 语句、文件操作 | 天然可见 | 阻断/告警 | 侵入应用、语言绑定、性能 |
| CDN / 云 WAF（SaaS） | L7（边缘） | 同 WAF + Bot/CC/DDoS | 是（证书托管） | 拦截/挑战/限速 | 数据出域、源站 IP 暴露、回源绕过 |
| DDoS 高防 | L3/L4 + L7 泛洪 | 流量速率、连接数、SYN/CC | 部分 | 清洗/黑洞 | 单请求里的注入载荷 |

**关键结论**：这些不是互斥关系，而是纵深防御的不同层。一个常见的生产组合是：

```
Internet → CDN/云WAF（吸收 volumetric + 粗粒度规则）
        → 本地 WAF（自建 ModSecurity + CRS，做精细规则与虚拟补丁）
        → Nginx/网关（限流、认证、路由）
        → 应用（参数化查询、输出编码等根治措施）
```

### 1.3 部署形态：流量路径决定能力上限

WAF 能做什么，首先取决于它**在不在流量的必经之路上**。

```mermaid
flowchart LR
    subgraph A["① 反向代理 / 串联（可阻断）"]
        C1[Client] --> W1[WAF 反向代理<br/>TLS 终止] --> U1[Upstream]
    end
    subgraph B["② 旁路镜像（仅检测）"]
        C2[Client] --> S2[交换机/负载均衡]
        S2 --> U2[Upstream]
        S2 -. 镜像流量 .-> W2[WAF 检测节点<br/>只告警]
    end
    subgraph C["③ 主机模块（进程内）"]
        C3[Client] --> N3[Nginx + ModSecurity 模块] --> U3[本地应用]
    end
```

| 形态 | 能否阻断 | TLS 可见性 | 改造成本 | 典型场景 |
| --- | --- | --- | --- | --- |
| 反向代理 / 串联网关 | 能 | 需终止 TLS（或持有私钥） | 需改 DNS / 接入层 | 自建 WAF 主流方案 |
| 透明桥接 | 能 | 仍需终止 TLS | 无需改 IP，网络层改造复杂 | 老机房、无法改 DNS |
| 旁路镜像（SPAN/TAP/流量镜像） | **不能** | 通常不可见 | 最低 | **上线前观察期、误报评估、合规审计** |
| Web 服务器内嵌模块 | 能 | 天然可见 | 与 Web 进程强耦合 | 本文的 Nginx connector |
| 云原生 Ingress / Sidecar / WASM | 能 | 由网格统一管理 | 中 | K8s、Envoy、Caddy |
| SaaS 云 WAF | 能 | 证书托管到边缘 | 改 DNS/CNAME | 快速上线、弹性扩容 |

> **旁路镜像是最被低估的上线手段**：CRS 官方在 2026 年专门发文建议「迁移 CRS 3 → 4 之前，先镜像流量」（*Mirror Your Traffic First*）。因为 WAF 的最大风险从来不是「拦不住」，而是「把正常业务拦了」。先只观察、后阻断，是唯一稳妥的路径。

### 1.4 负向安全模型 vs 正向安全模型

- **负向模型（黑名单 / negative security model）**：定义「什么是坏的」，其余放行。OWASP CRS 属于此类。优点是通用、开箱即用；缺点是永远滞后于新攻击、需要持续调误报。
- **正向模型（白名单 / positive security model）**：定义「什么是好的」，其余拒绝。例如根据 OpenAPI Schema 规定 `/api/order/{id}` 的 `id` 必须是 1–20 位纯数字，长度上限 32。优点是理论上抗绕过；缺点是维护成本高、业务变更就要改规则。
- **现实做法**：CRS 打底（负向）+ 对关键接口补正向约束（第 7 节有示例）+ 应用层做根治。

---

## 2. 原理篇（一）：WAF 看到的 HTTP，不是你以为的 HTTP

这一节是全文最核心的部分。**不理解解析，就不理解绕过。**

### 2.1 一次请求的完整链路

```
Client
  │ TCP 三次握手
  │ TLS 1.2/1.3 握手（SNI、ALPN 协商 h2 / http/1.1）
  ▼
[Nginx 监听 443]  ← 证书私钥在这里，明文 HTTP 从这里开始才可见
  │ TLS 终止 / 解密
  │ HTTP 帧解析：请求行、Header、Body（HTTP/2 是 HEADERS/DATA 帧重组）
  ▼
[ModSecurity connector]
  │ phase 1  request headers   （Nginx rewrite phase）
  │ phase 2  request body      （Nginx preaccess phase）
  │ ★ 检测与阻断决策在此完成
  ▼
[proxy_pass → Upstream]
  │ phase 3  response headers  （header filter）
  │ phase 4  response body     （body filter）
  │ phase 5  logging           （log phase，写审计日志）
  ▼
Client
```

Nginx connector 的 phase 映射（来自官方文档）非常重要，因为它决定了**规则能拿到什么数据**：

| ModSecurity phase | 内容 | Nginx 内部阶段 | 能拿到 |
| --- | --- | --- | --- |
| 1 | 请求头 | rewrite phase | URI、Header、Cookie、args（URL 部分） |
| 2 | 请求体 | preaccess phase（master 分支已移到 access phase，位于 `allow/deny`、`auth_*` 之后） | POST 参数、JSON、multipart 文件 |
| 3 | 响应头 | header filter | 状态码、Set-Cookie、Server |
| 4 | 响应体 | body filter | HTML、报错堆栈、数据泄露 |
| 5 | 日志 | log phase | 全量事务，写 audit log |

> **易踩的坑**：如果你把自定义规则写成 `phase:1` 却去检测 `ARGS` 里的 POST body，永远匹配不到——因为 phase 1 时请求体还没被读取。反之，在 `phase:2` 才做 `ctl:ruleEngine=Off` 之类的操作，phase 1 的规则已经跑完了。

**TLS 可见性是硬前提**：WAF 若不做 TLS 终止、又不持有私钥，那么从 `ClientHello` 之后的所有内容对它都是密文，规则引擎等于关闭。这也是为什么「在负载均衡后面串一个透明 WAF」在没有证书卸载能力的情況下基本无效。

### 2.2 规范化（Transformation）：WAF 的第一道内功

原始字节 ≠ 应用最终看到的值。同一个单引号，可以写成：

| 表示 | 说明 |
| --- | --- |
| `'` | 明文 |
| `%27` | 一次 URL 编码 |
| `%2527` | 双重 URL 编码（应用若二次解码就变成 `'`） |
| `%%32%37` | 混合编码 |
| `&#39;` / `&#x27;` | HTML 实体 |
| `\u0027` | JSON / JS Unicode 转义 |
| `%u0027` | 非标准 IIS 风格 Unicode 编码 |
| `+` | `application/x-www-form-urlencoded` 下的空格 |

WAF 必须在匹配前，把输入**规范化（canonicalize / normalize）**成统一形态。ModSecurity 用 `t:` 变换函数实现，且**顺序敏感**、**可叠加**：

```apache
SecRule ARGS "@rx (?i)(?:union\s+select|or\s+1\s*=\s*1)" \
    "id:100001,\
    phase:2,\
    t:none,\
    t:urlDecodeUni,\
    t:htmlEntityDecode,\
    t:jsDecode,\
    t:lowercase,\
    t:compressWhitespace,\
    t:removeComments,\
    deny,status:403,\
    msg:'SQL injection pattern',\
    tag:'attack-sqli'"
```

常用变换函数：

| 变换 | 作用 |
| --- | --- |
| `t:none` | 清空变换链（几乎总是第一条，避免继承默认变换） |
| `t:urlDecodeUni` | URL 解码 + Unicode/UTF-8 解码（防 `%uXXXX`、多字节） |
| `t:htmlEntityDecode` | `&#39;` → `'` |
| `t:jsDecode` | `\u0027` → `'` |
| `t:lowercase` / `t:uppercase` | 大小写归一，防 `UnIoN` |
| `t:compressWhitespace` | 多空白压成单空格，防 `union/**/select` 的空白变体 |
| `t:removeComments` / `t:replaceComments` | 去 SQL/C 注释 |
| `t:normalizePath` / `t:normalisePathWin` | `../`、`..\`、`;` 路径参数归一 |
| `t:removeNulls` | 去 `\0` |
| `t:utf8toUnicode` | 配合 `SecUnicodeMapFile` 处理非 ASCII 码点 |

> **原理要点**：规范化必须**模拟后端应用的解码顺序**。如果应用先 `urldecode` 一次、框架再解一次，而 WAF 只解一次，就出现「WAF 看到 `%2527`，应用看到 `'`」的解析差异——这就是双重编码绕过的根因。CRS 通过 `920xxx` 协议类规则主动拒绝多重编码、非法 URL 编码、非法 UTF-8 来收窄这个缺口。

### 2.3 Body 处理器：Content-Type 决定「看得见什么」

ModSecurity 依据 `Content-Type` 选择 body processor：

| Content-Type | Processor | 解析出的变量 |
| --- | --- | --- |
| `application/x-www-form-urlencoded` | URLENCODED | `ARGS`、`ARGS_NAMES` |
| `multipart/form-data` | MULTIPART | `ARGS`、`FILES`、`FILES_NAMES`、`MULTIPART_*` |
| `application/json` | JSON | `ARGS`（JSON 键展开）、`REQBODY_PROCESSOR` |
| `text/xml`、`application/xml` | XML | `XML:/*` |
| 其他 / 缺失 | 默认（不解析或按 URLENCODED） | `REQUEST_BODY` 原始字节 |

由此产生几个经典盲区：

- **未声明 Content-Type**：客户端发 body 但不带 `Content-Type`，引擎可能不解析 body，载荷直达后端。CRS 4 的 `tx.enforce_bodyproc_urlencoded`（`crs-setup.conf` 中 id 900010）就是为关闭这个绕过而设，但开启会带来误报，需评估。
- **`+json` 子类型与 AWS JSON**：CRS 4.30.0 / 4.25.2 之前，`application/*+json` 与 `application/x-amz-json-1.0` 会被 920420 直接拦掉或不被解析；新版本默认放行并解析为 JSON。这正说明「规则集的版本」会实质改变可见性。
- **multipart charset 绕过**：CRS 4.30.0 / 4.25.2 LTS 修复的三个安全公告里，就包括「混合大小写 charset 参数跳过字符集检查」和「multipart 中第二个 charset 值隐藏非法值」。这类修复本质上都是在补**解析器与规则之间的缝隙**。
- **请求体大小与截断**：`SecRequestBodyLimit` 默认是 12.5 MB，`SecRequestBodyNoFilesLimit` 128 KB。超出部分若不拒绝，就是「检测了前半段、放行了后半段」。libModSecurity v3 有个特别要注意的行为：**`SecRequestBodyLimitAction` 在 v3 中默认 unset，超限会丢弃数据并设置 `INBOUND_DATA_ERROR`，但不拒绝请求**；只有显式配置 `Reject` 且 `SecRuleEngine On` 时才生效。务必显式写出来。

### 2.4 变量集合（Collections）

规则匹配的「数据源」：

| 集合 | 内容 |
| --- | --- |
| `REQUEST_URI` / `REQUEST_FILENAME` / `QUERY_STRING` / `REQUEST_LINE` | 请求行与路径 |
| `ARGS` / `ARGS_NAMES` / `ARGS_GET` / `ARGS_POST` | 参数（键值） |
| `REQUEST_HEADERS:User-Agent` / `REQUEST_HEADERS:Content-Type` | 请求头 |
| `REQUEST_COOKIES` / `REQUEST_COOKIES_NAMES` | Cookie |
| `REQUEST_BODY` / `REQBODY_ERROR` / `REQBODY_PROCESSOR_ERROR` | 原始 body 与解析错误标志 |
| `FILES` / `FILES_NAMES` | 上传文件 |
| `TX` | 事务级变量（CRS 用它存 anomaly score、paranoia level） |
| `IP` / `SESSION` | 持久化集合（需 `initcol`，配合 `expirevar` 做频率统计） |
| `RESPONSE_STATUS` / `RESPONSE_HEADERS` / `RESPONSE_BODY` | 响应侧 |
| `MATCHED_VAR` / `MATCHED_VAR_NAME` | 最近一次匹配的变量与值（写日志、做排除时非常有用） |

> **调优提示**：绝大多数误报可以通过「只对某个变量/某个参数排除」解决，而不是整条规则删掉。见 6.8 节。

### 2.5 核心概念：Parser Differential（解析差异）

把上面几节收敛成一句话：

> **WAF 绕过 ≈ 让 WAF 的解析器与后端应用的解析器，对同一串字节得出不同的结论。**

WAF 是一个「中间人」，它必须**重新实现**一遍 HTTP 解析、URL 解码、参数拆分、JSON 解析、路径规范化。只要它的实现与 Tomcat / PHP / Node / Spring / .NET 有任何一处不同，攻击者就能构造「WAF 看是无害、应用看是攻击」的输入。

这解释了为什么：

- 规则集永远在更新（新版本修复的是解析缝隙，不只是加关键词）；
- 只靠「加黑名单关键词」无法根治绕过；
- **根治手段在应用层**（参数化查询、输出编码、白名单校验），WAF 只是争取时间的补偿控制。

```mermaid
flowchart TD
    A[攻击者构造字节流] --> B[WAF 解析器]
    A --> C[后端应用解析器]
    B --> D{WAF 判定}
    C --> E{应用实际执行}
    D -->|判定无害| F[放行]
    D -->|判定攻击| G[403]
    E -->|实际是攻击载荷| H[漏洞被利用]
    F --> H
    style H fill:#ffe6e6,stroke:#c00
```

---

## 3. 原理篇（二）：检测引擎如何判定「这是攻击」

### 3.1 SecLang：一条规则的四个要素

```apache
SecRule  VARIABLES  "OPERATOR"  "id:.., phase:.., t:.., ACTIONS"
         └ 数据源    └ 判定条件   └ 动作/元数据/变换
```

拆开看：

```apache
SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/* \
    "@rx (?i)(?:select\s+.*?\s+from|union\s+select)" \
    "id:942100,\
    phase:2,\
    block,\
    t:none,t:urlDecodeUni,t:lowercase,\
    msg:'SQL Injection Attack Detected via libinjection',\
    logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}',\
    tag:'application-multi',tag:'attack-sqli',tag:'OWASP_CRS',\
    severity:'CRITICAL',\
    setvar:'tx.sql_injection_score=+%{tx.critical_anomaly_score}',\
    setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
```

- **VARIABLES**：`|` 表示并集，`!` 表示排除，`:` 可取子元素或正则筛选。
- **OPERATOR**：`@rx` 正则、`@pm` / `@pmFromFile` 多模式匹配、`@contains`、`@streq`、`@beginsWith`、`@ipMatch`、`@detectSQLi`（libinjection）、`@detectXSS`、`@validateUrlEncoding`、`@validateUtf8Encoding`、`@validateByteRange`、`@lt/@gt`、`@inspectFile`。
- **ACTIONS** 分六类：
  - *disruptive*：`deny` / `drop` / `redirect` / `pass` / `allow`（一条规则最多一个）
  - *flow*：`chain` / `skip` / `skipAfter`
  - *metadata*：`id`（必填且唯一）/ `msg` / `tag` / `severity` / `ver` / `logdata`
  - *variable*：`setvar`
  - *logging*：`log` / `nolog` / `auditlog` / `noauditlog`
  - *transformation*：`t:xxx`
  - *non-disruptive*：`ctl:`（运行时改引擎行为，最常用于排除规则）

`chain` 用来表达「与」逻辑，是写精确规则的关键：

```apache
SecRule REQUEST_URI "@beginsWith /admin" "id:100010,phase:1,pass,nolog,chain"
    SecRule REMOTE_ADDR "!@ipMatch 10.0.0.0/8,192.168.0.0/16" \
        "t:none,deny,status:403,msg:'admin access from untrusted network'"
```

### 3.2 两种判定模型：自包含 vs 异常评分

| 维度 | 自包含模式（Self-contained / traditional） | 异常评分模式（Anomaly Scoring，CRS 默认） |
| --- | --- | --- |
| 判定方式 | 第一条命中即 `deny` | 每条命中累加分数，phase 2 末 / phase 5 前统一评估 |
| 默认动作 | `SecDefaultAction "phase:1,log,auditlog,deny,status:403"` | `SecDefaultAction "phase:1,log,auditlog,pass"` |
| 日志完整性 | 只记录第一条命中 | 记录**所有**命中规则，便于分析攻击链 |
| 可调性 | 差 | 阈值、PL、严重度分值都可调 |
| 上线友好度 | 差（一开就拦） | 好（可先抬高阈值观察） |
| 资源开销 | 略低 | 略高（要跑完全部规则） |

CRS 4 的默认计分（`crs-setup.conf` 中 id 900100）：

| 严重度 | 分值 | 主要来源 |
| --- | --- | --- |
| `CRITICAL` | 5 | 93x/94x 应用攻击规则（SQLi、RCE、XSS） |
| `ERROR` | 4 | 95x 出站泄露规则 |
| `WARNING` | 3 | 91x 恶意客户端规则 |
| `NOTICE` | 2 | 92x 协议违规规则 |

判定逻辑（简化）：

```
每条命中规则:  tx.anomaly_score_pl1 += severity_score
phase 2 末:    if tx.anomaly_score_pl1 >= tx.inbound_anomaly_score_threshold  → 403
phase 5 前:    if 出站累计分   >= tx.outbound_anomaly_score_threshold → 403 / 屏蔽响应体
```

默认阈值（`crs-setup.conf` 中 id 900110）：**inbound = 5，outbound = 4**。含义是「一条 CRITICAL 规则命中就拦」。

> **新部署策略（官方推荐）**：观察期把 `tx.inbound_anomaly_score_threshold` 临时调到 100 以上，让所有规则照常告警但不阻断；收集 24–72 小时日志、处理完误报后，再降回 5。这比直接 `SecRuleEngine DetectionOnly` 更贴近真实阻断行为（因为 DetectionOnly 下 `SecRequestBodyLimitAction` 会被自动降为 `ProcessPartial`）。

CRS 4 还引入了两层 paranoia level 拆分：

- `tx.blocking_paranoia_level`（id 900000）：影响评分的规则等级，默认 1。
- `tx.detection_paranoia_level`（id 900001）：执行但不计入评分的规则等级，默认等于 blocking PL。

用途很巧妙：**在 PL1 上稳定运行，同时让 PL2 规则只记录不拦截**，用来评估升级 PL 会不会引入误报，而不用担心业务被拦。注意代价：检测等级提高带来的性能开销与提高 blocking PL 相同。

| 象限 | 低 PL | 高 PL |
| --- | --- | --- |
| **高阈值** | 新站点观察期 | 实验站点 |
| **低阈值** | 标准站点（推荐起点） | 高安全站点 |

### 3.3 语义检测：libinjection 为什么比正则强

正则的本质是「模式匹配」，而攻击者可以用注释、空白、大小写、等价语法无限变形：

```sql
' OR 1=1--
' /**/Or/**/ 1/**/=/**/1 --
' oR 0x31=0x31 --
' || 'a'='a
UNION/**/ALL/**/SELECT 1,2,3--
```

**libinjection** 的思路完全不同：它把输入当作一段可能的 SQL 片段，先做**词法切分（tokenize）**，得到 token 序列（字符串、数字、运算符、关键字、注释…），再判断「这个 token 序列是否构成一段语法上合法的 SQL 表达式」。

```
输入:  1' OR 1=1 --
tokens: NUMBER STRING KEYWORD NUMBER OPERATOR NUMBER COMMENT
判定:  能构成合法 SQL 表达式 → SQLi
```

优点：对空白、注释、大小写、十六进制等价形式天然免疫，误报低于粗暴正则。缺点：对上下文不敏感、无法覆盖所有方言，所以 CRS 仍然把 libinjection（如 942100）与大量正则规则叠加使用。

**正则的性能陷阱（ReDoS）**：PCRE2 支持回溯，`(a+)+$` 这类嵌套量词在恶意输入上会产生指数级回溯，单请求就能打满一个 CPU 核。ModSecurity 提供 `SecPcreMatchLimit` / `SecPcreMatchLimitRecursion` 兜底（v3 从 3.0.10 起对 `@rx` 真正生效），超限会置 `MSC_PCRE_LIMITS_EXCEEDED`，官方推荐配置里用 id 200005 的 `SecRule TX:/^MSC_/` 把这类内部错误直接 `deny`。CRS 4 已全面兼容 RE2 / Hyperscan——这两者不做回溯，从根上规避 ReDoS，且 Hyperscan 支持大规模多模式并行匹配，是高吞吐场景的首选。

```apache
# modsecurity.conf 中的防护（官方推荐配置）
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 1000
SecRule TX:/^MSC_/ "!@streq 0" \
    "id:'200005',phase:2,t:none,log,deny,msg:'ModSecurity internal error flagged: %{MATCHED_VAR_NAME}'"
```

### 3.4 CRS 4 的规则分层

| 文件前缀 | 职责 | 典型规则 |
| --- | --- | --- |
| `REQUEST-900-*` | 初始化、排除包（在 CRS 之前加载） | 901xxx 初始化、自定义排除 |
| `REQUEST-901-*` | CRS 自身初始化 | 901001 等 |
| `REQUEST-91x-*` | 恶意客户端 / 扫描器 / 爬虫 | 913100 扫描器 UA |
| `REQUEST-92x-*` | 协议合规 | 920420 Content-Type 校验、920120 空字符 |
| `REQUEST-93x-*` | RCE / 命令注入 / SSTI / PHP / Java | 932xxx 命令注入（4.30 起也检查 URL 路径） |
| `REQUEST-94x-*` | SQLi / XSS / LFI / RFI / 会话固定 | 942100 SQLi、941100 XSS |
| `RESPONSE-95x-*` | 响应泄露（堆栈、SQL 报错、WebShell） | 95x |
| `RESPONSE-959-*` | 阻断评估（异常评分在这里落地 403） | 959100 |
| `RESPONSE-999-*` | CRS 之后的排除包 | 改阻断动作、后置排除 |

规则 ID 是有语义的（如 `942` = SQLi 家族），tag 也是（`attack-sqli`、`paranoia-level/1`、`OWASP_CRS`、`CAPEC`、`PCI`）。**调优时按 rule id 聚合日志，是效率最高的做法**。

与 OWASP Top 10 的粗略映射：

| OWASP Top 10 | CRS 覆盖 |
| --- | --- |
| A01 失效的访问控制 | 部分（路径/文件访问规则），**业务逻辑越权基本不覆盖** |
| A02 加密失败 | 弱（TLS 配置不归 WAF 管） |
| A03 注入 | **强**（93x/94x） |
| A04 不安全设计 | 不覆盖 |
| A05 安全配置错误 | 中（响应泄露、默认文件、错误信息） |
| A06 自带缺陷组件 | 弱（靠虚拟补丁临时缓解） |
| A07 身份识别与认证失败 | 弱（配合限流/网关） |
| A08 软件与数据完整性失败 | 中（部分反序列化/webshell 特征） |
| A09 日志与监控失败 | **WAF 本身是重要日志源** |
| A10 SSRF | 部分（URL 参数中的内网地址/协议特征） |

### 3.5 响应侧检测与虚拟补丁（Virtual Patching）

`phase:3/4` 检查响应头和响应体，用于发现：数据库报错回显、堆栈跟踪、源码泄露、WebShell 特征、敏感数据外泄。配置上通过 `SecResponseBodyAccess On` + `SecResponseBodyMimeType` 控制（只检查文本类，避免对图片/压缩包做无谓缓冲），并用 `SecResponseBodyLimit` 限制缓冲大小。

**虚拟补丁**是 WAF 最有价值、也最被低估的用途：当某个组件爆出 CVE、但应用还没来得及升级时，在 WAF 层写一条精确规则临时封堵该漏洞的请求特征。

例如针对 Log4Shell 类 `${jndi:ldap://...}` 载荷，可以在**多重编码之后**检测所有参数（示例见第 7 节）。它的定位必须说清楚：

> 虚拟补丁是**临时规避**，不是根治。它买的是「补丁窗口期」，到期必须升级组件并下线这条规则，否则规则集里会堆积大量过期逻辑，反过来成为误报源。

### 3.6 Bot / CC / 速率层：WAF 之外的补充

CRS 主要做「内容检测」，对高频请求、慢速攻击、Credential Stuffing 的能力有限。生产上需要叠加：

- **Nginx 原生限流**：`limit_req_zone` / `limit_conn`（成本低、在 WAF 之前生效，能保护 WAF 自身）
- **ModSecurity 持久化集合**：`initcol:ip=%{remote_addr}` + `expirevar` + 阈值（按 IP 统计，可做熔断）
- **挑战机制**：JS Challenge / CAPTCHA / Proof-of-Work（云 WAF 与 BunkerWeb 内置，自建需自行实现）
- **指纹与行为**：TLS JA3/JA4、HTTP/2 指纹、鼠标/键盘行为、无头浏览器特征

### 3.7 误报与漏报：调优闭环

```mermaid
flowchart LR
    A[DetectionOnly / 高阈值上线] --> B[收集审计日志 24-72h]
    B --> C[按 rule id 聚合 Top N]
    C --> D{逐条判定}
    D -->|真实攻击| E[保留规则, 确认阈值]
    D -->|误报 FP| F[写最小范围排除规则]
    F --> G[回归验证: 合法请求 200 / 攻击 403]
    G --> H[降低阈值 或 提高 PL]
    H --> I[SecRuleEngine On]
    I --> B
```

**排除规则的三种粒度（从宽到窄，优先选最窄的）**：

| 粒度 | 写法 | 风险 |
| --- | --- | --- |
| 全局删规则 | `SecRuleRemoveById 942100` | 高，整站失去该检测 |
| 移除某变量目标 | `SecRuleUpdateTargetById 942100 "!ARGS:content"` | 中，所有请求的 `content` 参数不再检测 |
| **条件 + 目标级排除** | `ctl:ruleRemoveTargetById=942100;ARGS:content`，限定 URI/参数 | **低，推荐** |

---

## 4. 原理篇（三）：WAF 为什么会被绕过

把所有绕过手法归类，本质只有三类：**解析差异**、**规则盲区**、**语义等价**。下表可直接当作安全评审 checklist。

| 手法 | 例子 | 根因 | 防御 |
| --- | --- | --- | --- |
| 多重 URL 编码 | `?id=%2527` | WAF 解一次，应用解两次 | 拒绝多重/非法编码（CRS 920xxx），`t:urlDecodeUni` |
| 混合编码 / Unicode 归一 | `%u0027`、`\uFF07`、`%c0%a7` | 解码器实现不一致 | `SecUnicodeMapFile`、非法 UTF-8 拒绝 |
| 宽字节注入（GBK 等） | `%bf%27` | 多字节字符集吞掉转义符 | 统一 UTF-8，禁止非常规 charset |
| 大小写 / 注释 / 空白变体 | `UnIoN/**/SeLeCt` | 正则未归一化 | `t:lowercase,t:compressWhitespace,t:removeComments` + libinjection |
| HTTP 参数污染 HPP | `?id=1&id=2' or 1=1--` | WAF 取第 1 个，PHP/Node/Java 取最后或拼接 | 拒绝重复参数名，或对所有同名参数逐一检测 |
| 路径参数 / 矩阵参数 | `/admin;jsessionid=x/../api` | 路径规范化差异 | `t:normalizePath`、限制 `;`、上游统一解析 |
| Content-Type 错配 | 声明 `text/plain` 实为 JSON；或不带 C-T | body processor 选择差异 | `tx.enforce_bodyproc_urlencoded`、920420、固定接口 C-T 白名单 |
| multipart 边界 / charset 混淆 | 混合大小写 `CharSet=`、第二个 charset 值 | 解析器与规则对参数解析不一致 | 升级到 CRS ≥ 4.30.0 / 4.25.2（修复了三类 charset 绕过） |
| chunked / 畸形分块 | 畸形 chunk size、走私 | 分块重组差异 | Nginx 严格解析，禁止 upstream 连接复用走私 |
| **HTTP 请求走私（CL.TE / TE.CL）** | 同时给 `Content-Length` 与 `Transfer-Encoding` | WAF 与后端对「请求边界」判断不同，后续请求被拼接 | 拒绝同时出现两者、WAF→源站统一 HTTP/1.1 或强制 HTTP/2、关闭长连接复用 |
| 超长参数 / 参数数量 | 超大 body、上千参数 | 截断后只检测部分 | `SecRequestBodyLimit Reject`、`SecArgumentsLimit` + 200007 规则 |
| 应用层二次解码 | 应用自己再 `urldecode` | WAF 解码次数少 | 与开发对齐解码链；根治在应用层 |
| ReDoS 导致 fail-open | 构造让正则回溯爆炸的输入 | 引擎超时/异常后放行 | `SecPcreMatchLimit`、RE2/Hyperscan、`TX:/^MSC_/` 兜底 deny |
| **TLS 未终止** | WAF 只做 L4 转发 | 完全不可见 | 在 WAF 终止 TLS 或接入 CDN 型 WAF |
| **业务逻辑漏洞** | 改价格、越权查他人订单 | 请求语法完全合法 | **WAF 结构性盲区**，必须靠应用层鉴权与服务端校验 |

### 4.1 关于 HTTP 请求走私，多说两句

这是「解析差异」最危险的形态，因为它不只是绕过一条规则，而是让 WAF 对**请求边界**的认知整体错位：

```
POST / HTTP/1.1
Host: example.com
Content-Length: 6
Transfer-Encoding: chunked

0

G
```

如果 WAF 按 `Content-Length` 认为请求到此结束，而后端按 `Transfer-Encoding` 认为后面还有数据，那么 `G` 会被拼接到下一个请求前面，形成「WAF 从未见过的请求」。防御要点：

1. WAF 与源站使用**同一个协议版本和解析实现**（推荐 WAF → 源站统一 HTTP/1.1 且禁用连接复用，或端到端 HTTP/2）。
2. 拒绝同时出现 `Content-Length` 与 `Transfer-Encoding` 的请求（CRS 920xxx 协议规则覆盖）。
3. Nginx 侧保持 `proxy_http_version 1.1` 与合理的 `proxy_request_buffering`，避免把未缓冲的 body 直接透传。

### 4.2 必须承认的边界

> **WAF 不修复漏洞，它只提高攻击成本。**

- 它对「语法合法但语义恶意」的请求（越权、金额篡改、逻辑绕过）基本无能为力；
- 它依赖规则集更新，0day 面前存在窗口期；
- 它自身是一个有状态、会解析复杂输入的 C++ 程序，也可能成为攻击面（历史上多次出现解析器的 CVE）；
- 串联部署意味着它成为新的单点故障与延迟来源。

所以第 6 节的实施重点，一半在「装」，一半在「可灰度、可观测、可回滚」。

---

## 5. 方案选型：什么时候不该自建 WAF

| 方案 | 引擎 / 规则 | 部署 | TLS | 可观测性 | 运维成本 | 适合 |
| --- | --- | --- | --- | --- | --- | --- |
| **ModSecurity v3 + OWASP CRS（本文主线）** | C++ / CRS 4，生态最成熟 | Nginx 动态模块 | 需自管证书 | 审计日志需自建管道 | 中（调优费时） | 有运维团队、需掌控规则与数据 |
| OWASP Coraza | Go / 兼容 SecLang + CRS | Caddy / HAProxy(SPOA) / Envoy(WASM) | 同上 | 同上 | 中 | 非 Nginx 技术栈、云原生 |
| BunkerWeb | Nginx + ModSecurity + CRS 默认开启 | 独立反向代理，带 Web UI | 自动证书 | 内置 | 低 | 想快速上线、少造轮子 |
| 雷池 SafeLine / 南墙等国产 | 自研语义引擎 | 容器化反代 | 自管 | 内置控制台 | 低 | 中文界面、语义检测、合规诉求 |
| 云 WAF（CDN 型） | 厂商规则 + 威胁情报 | 改 DNS/CNAME | 证书托管 | 控制台 + API | 最低 | 无专职安全团队、需抗 DDoS/弹性 |
| RASP | 应用内探针 | 注入进程 | 天然可见 | APM 集成 | 高（侵入性） | 需要函数栈级精度 |

**建议不要自建 WAF 的情况**：

- 没有专人持续处理误报（WAF 上线后 1–3 个月的调优工作量常被严重低估）；
- 业务迭代快、接口参数形态频繁变化，却没有接口 Schema 管理；
- 只需要抗 CC/DDoS 和基础拦截，云 WAF 性价比更高；
- 无法接受串联引入的额外一跳延迟与故障域。

**建议自建的情况**：数据不能出域、需要虚拟补丁精确封堵特定 CVE、需要与内部 SOC/日志平台打通、需要自定义规则做业务级防护。

---

## 6. 实施篇：一次可回滚的生产落地

本节以 **Nginx + libModSecurity v3 + OWASP CRS 4** 为主线，目标是搭出一个「观察期 → 调优 → 阻断 → 监控 → 可秒级回滚」的完整闭环。

### 6.0 前置：先诊断，别急着改

> **⚠️ 风险提醒**：把 WAF 串入生产链路会改变流量路径，配置错误可导致**全站 403 或 5xx**。必须在变更窗口执行，先备份、先灰度、先准备回滚，禁止直接在承载全部流量的节点上首次启用阻断模式。

**第一步永远是收集信息**（Debian 系 / RHEL 系命令一致的部分合并给出）：

```bash
# 系统版本
cat /etc/os-release

# Nginx 版本与编译参数（源码编译动态模块时必须完全对齐）
nginx -v
nginx -V 2>&1 | tr ' ' '\n' | grep -E 'configure|with-compat|--prefix|--modules-path'

# 当前监听与进程
ss -tlnp | grep -E ':80|:443'
systemctl status nginx --no-pager

# 后端连通性与基线响应时间
curl -sS -o /dev/null -w 'status=%{http_code} time=%{time_total}s\n' http://127.0.0.1:8080/health

# 资源基线（后面做性能对比要用）
free -h; df -h /var/log; nproc
```

**备份与回滚三件套（必须先做）**：

```bash
# Debian 系 / RHEL 系通用
BACKUP_DIR="/root/waf-backup/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
cp -a /etc/nginx "$BACKUP_DIR/nginx"
printf '%s\n' "$BACKUP_DIR" > /root/waf-backup/LAST
echo "备份完成: $BACKUP_DIR"

# 记录当前 engine 状态与已加载模块，便于对比
nginx -T > "$BACKUP_DIR/nginx-T.before" 2>&1
```

回滚命令（记住它，出事时不需要现想）：

```bash
BACKUP_DIR=$(cat /root/waf-backup/LAST)
cp -a "$BACKUP_DIR/nginx/." /etc/nginx/
nginx -t && systemctl reload nginx
```

**最紧急情况**（不改配置文件，秒级旁路 WAF）：在 server 块里把 `modsecurity on;` 改成 `modsecurity off;` 后 `nginx -t && systemctl reload nginx`；或直接用本仓库的 `scripts/rollback.sh`。

### 6.1 架构与目录约定

```
/etc/nginx/
├── nginx.conf                          # load_module 在主上下文
├── modules-enabled/50-mod-http-modsecurity.conf
├── modsecurity.conf                    # 引擎基础配置（SecRuleEngine 在这里）
├── modsecurity_includes.conf           # Include 顺序：引擎 → crs-setup → rules
├── unicode.mapping
├── owasp-crs/                          # CRS 4 解压目录
│   ├── crs-setup.conf
│   ├── rules/*.conf
│   ├── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
│   └── RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
├── conf.d/waf-site.conf                # 业务 server 块
└── /var/log/modsecurity/audit.log      # 审计日志
```

端口规划示例：`443` WAF 对外 → `127.0.0.1:8080` 后端应用（后端只监听本机，避免绕过 WAF 直连源站）。

```mermaid
flowchart LR
    U[Internet] -->|:443| W[Nginx + ModSecurity<br/>TLS 终止]
    W -->|检测命中| X[403 / 自定义拦截页]
    W -->|放行| A[127.0.0.1:8080 应用]
    A -->|响应| W --> U
    W -.->|audit.log| L[Vector/Fluent Bit<br/>→ Loki/ES]
    W -.->|error.log info| L
    L -.-> G[Grafana 告警]
```

### 6.2 Step 1：安装引擎与连接器

#### 路线 A（推荐）：发行版软件包

```bash
# 【Debian 系】Ubuntu 24.04/26.04、Debian 12/13
sudo apt update
sudo apt install -y nginx libnginx-mod-http-modsecurity modsecurity-crs
```

```bash
# 【RHEL 系】Rocky / AlmaLinux 8/9（需先启用 EPEL）
sudo dnf install -y epel-release
sudo dnf install -y nginx nginx-mod-modsecurity mod_security_crs
```

**双系差异与坑位**：

| 项 | Debian 系 | RHEL 系 |
| --- | --- | --- |
| 连接器包名 | `libnginx-mod-http-modsecurity` | `nginx-mod-modsecurity` |
| CRS 包名 | `modsecurity-crs` | `mod_security_crs` |
| 模块启用方式 | `/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf` | `/usr/share/nginx/modules/mod-modsecurity.conf`（由 nginx 主配置 include） |
| 基础配置 | `/etc/nginx/modsecurity.conf`（官方推荐配置默认 `SecRuleEngine DetectionOnly`） | `/etc/nginx/modsecurity.conf` |
| 示例站点 | `/etc/nginx/sites-available/default-modsecurity.conf` | `/etc/nginx/nginx.conf.modsecurity` |
| 防火墙 | `ufw allow 443/tcp` | `firewall-cmd --add-service=https --permanent && firewall-cmd --reload` |

> **Ubuntu 22.04 注意**：主仓库**没有** connector 包（只有 `libmodsecurity3` 3.0.6）。要么走路线 B 源码编译，要么使用 ModSecurity 项目维护者提供的 digitalwave APT 仓库（提供 3.0.18 预发布与 connector 1.0.5）。请以 `apt-cache policy libnginx-mod-http-modsecurity` 的实际输出为准，不要照抄别的发行版教程。

**验证安装**：

```bash
# 模块是否已加载
nginx -T 2>&1 | grep -i modsecurity

# 库版本
# 【Debian 系】
dpkg -l | grep -E 'libmodsecurity|modsecurity-crs|nginx-mod'
# 【RHEL 系】
rpm -qa | grep -E 'modsecurity|nginx-mod'

# 配置语法
sudo nginx -t
```

#### 路线 B：源码编译（需要新版本 / 定制选项 / Ubuntu 22.04）

> **⚠️ 风险提醒**：`make install` 会写入 `/usr/local`，`load_module` 会让 Nginx 在启动时加载外部 `.so`；版本或编译参数不匹配会直接导致 Nginx **启动失败**。务必先备份，并在非生产节点验证。

```bash
# 【Debian 系】编译依赖（官方 2026 文档）
sudo apt install -y build-essential automake libtool pkg-config \
    libyajl-dev libpcre2-dev libxml2-dev libcurl4-openssl-dev \
    liblua5.4-dev libmaxminddb-dev libfuzzy-dev liblmdb-dev \
    flex bison g++ wget gnupg
```

```bash
# 【RHEL 系】编译依赖
sudo dnf install -y gcc-c++ automake libtool pkgconf \
    yajl-devel pcre2-devel libxml2-devel libcurl-devel \
    lua-devel libmaxminddb-devel ssdeep-devel lmdb-devel \
    flex bison wget gnupg2
```

```bash
# 1) 下载并校验 libModSecurity v3.0.17 官方发布包
cd /usr/local/src
sudo wget https://github.com/owasp-modsecurity/ModSecurity/releases/download/v3.0.17/modsecurity-v3.0.17.tar.gz
sudo wget https://github.com/owasp-modsecurity/ModSecurity/releases/download/v3.0.17/modsecurity-v3.0.17.tar.gz.sha256
sudo sha256sum -c modsecurity-v3.0.17.tar.gz.sha256
sudo tar xzf modsecurity-v3.0.17.tar.gz
cd modsecurity-v3.0.17

# 2) 编译安装（默认 prefix=/usr/local/modsecurity）
sudo ./configure
sudo make -j"$(nproc)"
sudo make check
sudo make install

# 3) 让动态链接器找到新库
echo "/usr/local/modsecurity/lib" | sudo tee /etc/ld.so.conf.d/modsecurity.conf
sudo ldconfig
ldconfig -p | grep modsecurity
```

```bash
# 4) 编译 Nginx 动态模块：源码版本必须与 nginx -v 完全一致
NGINX_VER=$(nginx -v 2>&1 | awk -F/ '{print $2}')
echo "当前 Nginx: $NGINX_VER"
cd /usr/local/src
sudo wget "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
sudo tar xzf "nginx-${NGINX_VER}.tar.gz"

sudo wget https://github.com/owasp-modsecurity/ModSecurity-nginx/releases/download/v1.0.4/ModSecurity-nginx-v1.0.4.tar.gz
sudo tar xzf ModSecurity-nginx-v1.0.4.tar.gz

cd "nginx-${NGINX_VER}"
sudo ./configure --with-compat --add-dynamic-module=../ModSecurity-nginx-v1.0.4
sudo make modules
sudo cp objs/ngx_http_modsecurity_module.so /etc/nginx/modules/
```

> **要点**：`--with-compat` 生成 ABI 兼容的动态模块；但**Nginx 主版本与关键编译参数仍需与运行中的二进制一致**，否则 `nginx -t` 会报 "module is binary compatible" 之外的加载错误。用 `nginx -V` 逐项核对。若库装在非默认路径，编译前导出 `MODSECURITY_INC`（含 `modsecurity/modsecurity.h` 的目录）与 `MODSECURITY_LIB`（含 `libmodsecurity.so` 的目录）。

`nginx.conf` 主上下文第一行加载模块：

```nginx
load_module modules/ngx_http_modsecurity_module.so;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 6.3 Step 2：引擎基础配置

把本仓库 `config/modsecurity.conf` 放到 `/etc/nginx/modsecurity.conf`。核心指令（全部有官方依据）：

```apache
# 观察期：只记录不阻断。切换阻断时改为 On
SecRuleEngine DetectionOnly

# 必须开启，否则看不到 POST 参数
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
# v3 默认 unset，必须显式写；DetectionOnly 下会自动降为 ProcessPartial
SecRequestBodyLimitAction Reject
SecRequestBodyJsonDepthLimit 512
SecArgumentsLimit 1000

# 显式启用 JSON / XML body processor
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

# body 解析失败要拒绝，否则等于放行未检测内容
SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"

# 正则回溯防护
SecPcreMatchLimit 1000
SecPcreMatchLimitRecursion 1000
SecRule TX:/^MSC_/ "!@streq 0" \
    "id:'200005',phase:2,t:none,log,deny,msg:'ModSecurity internal error flagged: %{MATCHED_VAR_NAME}'"

# 响应体检查（只检查文本类，避免缓冲图片/压缩包）
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml application/json
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial

# 审计日志：JSON 需要编译时启用 YAJL，否则会写出 {"error":"..."}
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLog /var/log/modsecurity/audit.log

SecArgumentSeparator &
SecCookieFormat 0
SecUnicodeMapFile /etc/nginx/unicode.mapping 20127
SecStatusEngine Off
SecTmpDir /var/tmp/modsecurity/
SecDataDir /var/tmp/modsecurity/
```

**验证**：

```bash
sudo mkdir -p /var/log/modsecurity /var/tmp/modsecurity
sudo chown www-data:adm /var/log/modsecurity        # 【Debian 系】
# sudo chown nginx:nginx /var/log/modsecurity       # 【RHEL 系】
sudo nginx -t
```

> `SecAuditLogFormat JSON` 的坑（官方文档明确）：v3 即使未编译 YAJL 也会**接受**该指令，但每条日志会写成 `{"error":"ModSecurity was not compiled with JSON support."}`。上线后务必 `head -1 /var/log/modsecurity/audit.log` 确认格式；若看到该错误，改回 `Native` 或在编译时安装 `libyajl-dev` / `yajl-devel`。

### 6.4 Step 3：安装 OWASP CRS 4 并保证 Include 顺序

```bash
# 以 4.30.0 稳定版为例；生产求稳可选 4.25.2 LTS
CRS_VER=4.30.0
cd /usr/local/src
sudo wget "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VER}.tar.gz" -O "crs-${CRS_VER}.tar.gz"
sudo tar xzf "crs-${CRS_VER}.tar.gz"
sudo mv "coreruleset-${CRS_VER}" /etc/nginx/owasp-crs
cd /etc/nginx/owasp-crs
sudo cp crs-setup.conf.example crs-setup.conf

# 创建排除包文件（CRS 4 不再内置应用排除包，改为插件机制，这两个文件需自己建）
sudo touch rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
sudo touch rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
```

**Include 顺序是硬性的**（CRS 官方规定）：

```
1. modsecurity.conf（或 coraza.conf）
2. crs-setup.conf
3. rules/*.conf
```

`config/modsecurity_includes.conf`：

```apache
Include /etc/nginx/modsecurity.conf
Include /etc/nginx/owasp-crs/crs-setup.conf

# ⚠️ libModSecurity v3 不支持 IncludeOptional！
# 如果 CRS 包内的 .load 文件用了 IncludeOptional，必须改成 Include
Include /etc/nginx/owasp-crs/rules/*.conf

# 自定义规则放在 CRS 之后（SecRuleUpdateTargetById 要求目标规则已定义）
# 若需排除 phase:1 的 CRS 规则，改用 rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
Include /etc/modsecurity.d/custom-rules.conf
```

> 这是官方文档明确点出的坑：Debian/Ubuntu 的 `modsecurity-crs` 包生成的 `.load` 文件里带 `IncludeOptional`，而 libModSecurity3 **没有这个指令**，会直接启动失败。改成 `Include` 即可。

**观察期调优片段**（追加到 `crs-setup.conf`，规则 ID 唯一、放在 90x 初始化段）：

```apache
# 观察期：抬高阈值，让规则照常告警但不阻断
SecAction \
  "id:900110,\
  phase:1,\
  pass,\
  t:none,\
  nolog,\
  setvar:tx.inbound_anomaly_score_threshold=100,\
  setvar:tx.outbound_anomaly_score_threshold=100"

# PL1 起步；稳定后再评估提高
SecAction \
  "id:900000,\
  phase:1,\
  pass,\
  t:none,\
  nolog,\
  setvar:tx.blocking_paranoia_level=1"

# 关闭「无 Content-Type 时 body 不解析」的绕过面（可能引入误报，观察后再定）
# SecAction "id:900010,phase:1,pass,t:none,nolog,setvar:tx.enforce_bodyproc_urlencoded=1"
```

**验证**：

```bash
sudo nginx -t
# 若报 "Unknown directive IncludeOptional" → 按上文改成 Include
# 若报规则 ID 冲突 → 检查自定义规则是否占用了 900000-999999 段
```

### 6.5 Step 4：Nginx 站点接入

完整可粘贴配置见 `config/nginx.conf.example`，关键片段：

```nginx
# ---- http 上下文 ----
log_format waf '$remote_addr - $remote_user [$time_local] "$request" '
               'status=$status rt=$request_time uct=$upstream_connect_time '
               'urt=$upstream_response_time ua="$http_user_agent" '
               'xff="$http_x_forwarded_for" rid=$request_id';

# 在 WAF 之前先限流，保护 WAF 自身不被 CC 打满
limit_req_zone $binary_remote_addr zone=perip:10m rate=20r/s;

upstream app_backend {
    server 127.0.0.1:8080 max_fails=3 fail_timeout=10s;
    keepalive 64;
}

server {
    listen 443 ssl;
    http2 on;
    server_name www.example.com;

    ssl_certificate     /etc/ssl/certs/example.com.pem;
    ssl_certificate_key /etc/ssl/private/example.com.key;   # ⚠️ 私钥权限 0600，勿入 git
    ssl_protocols       TLSv1.2 TLSv1.3;

    access_log /var/log/nginx/waf-access.log waf;
    error_log  /var/log/nginx/waf-error.log info;   # CRS 告警主要写在这里

    # 把 Nginx 的 request_id 传给 ModSecurity，便于 access log 与 audit log 关联
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsecurity_includes.conf;
    modsecurity_transaction_id "waf-$request_id";

    # 自定义拦截页，避免暴露 WAF 指纹
    error_page 403 /waf-blocked.html;
    location = /waf-blocked.html { internal; root /usr/share/nginx/html; }

    location / {
        limit_req zone=perip burst=40 nodelay;
        proxy_pass http://app_backend;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For  $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection       "";
    }

    # 静态资源不做响应体检查，降低开销（按 location 覆盖规则）
    location ~* \.(?:jpg|jpeg|png|gif|ico|webp|zip|pdf|woff2?)$ {
        modsecurity_rules '
          SecResponseBodyAccess Off
        ';
        proxy_pass http://app_backend;
    }
}

server {
    listen 80;
    server_name www.example.com;
    return 301 https://$host$request_uri;
}
```

**几点 Why**：

- `error_log ... info`：CRS 的告警主要走 Nginx error log，级别不够会「拦了但看不到原因」。
- `modsecurity_transaction_id`：把 `$request_id` 注入审计日志，是排查「用户报障 → 找到对应 WAF 拦截记录」的关键。
- `proxy_set_header X-Forwarded-For`：WAF 反代后，后端看到的客户端 IP 会变成 WAF 的 IP；不传这个头，后端限流、风控、日志全都会错。
- `limit_req` 放在 WAF 之前：CC 攻击先被廉价的限流挡掉，避免昂贵的规则引擎被耗尽。
- 静态资源关闭 `SecResponseBodyAccess`：响应体缓冲是 WAF 主要的内存/延迟开销来源之一。

**验证**：

```bash
sudo nginx -t
sudo systemctl reload nginx       # reload 而非 restart，不断已有连接
systemctl status nginx --no-pager
ss -tlnp | grep ':443'
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
```

### 6.6 Step 5：灰度上线顺序

| 阶段 | SecRuleEngine | 阈值 | 时长 | 目标 |
| --- | --- | --- | --- | --- |
| ① 观察 | `DetectionOnly` | 100/100 | 24–72h | 确认无 5xx、延迟可接受、日志正常落盘 |
| ② 半阻断 | `On` | 100/100 | 24h | 验证阻断通路（手动触发一条规则看是否 403） |
| ③ 收敛 | `On` | 10 → 5 | 逐档 | 每降一档观察告警量与业务反馈 |
| ④ 稳态 | `On` | 5/4 | 长期 | 进入持续调优循环 |

切换阻断模式：

```apache
# /etc/nginx/modsecurity.conf
SecRuleEngine On
```

```bash
sudo nginx -t && sudo systemctl reload nginx
# 确认已生效（观察 audit log 中出现 disruptive 动作）
sudo tail -f /var/log/nginx/waf-error.log
```

> **不要跳步**。尤其不要从「刚装好」直接 `SecRuleEngine On` + PL2，那几乎必然造成业务误伤。

### 6.7 Step 6：验证与回归测试

本仓库 `scripts/verify-waf.sh` 封装了下列用例。手工版：

```bash
BASE="https://www.example.com"

# ① 正常请求 → 200（若这里 403，说明有误报，先别继续）
curl -sS -o /dev/null -w 'normal      = %{http_code}\n' "$BASE/"

# ② SQL 注入 → 403
curl -sS -o /dev/null -w 'sqli        = %{http_code}\n' \
  "$BASE/?id=1%27%20OR%20%271%27%3D%271"

# ③ XSS → 403
curl -sS -o /dev/null -w 'xss         = %{http_code}\n' \
  "$BASE/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

# ④ 路径遍历 → 403
curl -sS -o /dev/null -w 'traversal   = %{http_code}\n' \
  "$BASE/?file=../../../../etc/passwd"

# ⑤ Log4Shell 特征 → 403
curl -sS -o /dev/null -w 'jndi        = %{http_code}\n' \
  "$BASE/?x=%24%7Bjndi%3Aldap%3A%2F%2F127.0.0.1%2Fa%7D"

# ⑥ 扫描器 UA → 403
curl -sS -o /dev/null -w 'scanner     = %{http_code}\n' -A 'sqlmap/1.0' "$BASE/"

# ⑦ 中文/emoji 正常内容 → 200（重要的误报回归用例）
curl -sS -o /dev/null -w 'utf8        = %{http_code}\n' \
  --get --data-urlencode 'q=订单查询 😀 select 商品' "$BASE/search"
```

**查看拦截原因**：

```bash
# 若使用 JSON 审计日志
sudo tail -n 5 /var/log/modsecurity/audit.log | jq -r \
  '.transaction | {id, time, request:.request.uri, messages: [.messages[]?.message]}'

# 若使用 Native 格式，直接看 error log（info 级别）
sudo grep -i 'ModSecurity' /var/log/nginx/waf-error.log | tail -20
```

**期望结果**：观察期 ①⑦ 为 200，②–⑥ 也返回 200 但**审计日志里必须有对应规则命中**；阻断期 ②–⑥ 返回 403 且 ①⑦ 仍为 200。

> 本仓库 `scripts/verify-waf.sh` 用「期望状态码 + 期望日志命中」双判定，能区分「真的拦了」和「只是碰巧 404/502」。

### 6.8 Step 7：误报调优

**第一步：从日志里找出 Top 误报规则**：

```bash
# JSON 审计日志：按 rule id 聚合
sudo jq -r '.transaction.messages[]?.details.ruleId // empty' \
    /var/log/modsecurity/audit.log | sort | uniq -c | sort -rn | head -20

# Native / error log：提取 [id "xxxxxx"]
sudo grep -oE '\[id "[0-9]+"\]' /var/log/nginx/waf-error.log \
    | grep -oE '[0-9]+' | sort | uniq -c | sort -rn | head -20

# 看某条规则到底匹配了什么（MATCHED_VAR 是关键）
sudo grep '\[id "942100"\]' /var/log/nginx/waf-error.log | tail -5
```

**第二步：写最小范围排除**（放在 `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`，即 CRS 之前加载）：

```apache
# 场景：富文本编辑器提交 HTML，被 941100(XSS) 误报
# 推荐：只对 /api/article 的 content 参数、且仅对已登录管理员排除
SecRule REQUEST_URI "@beginsWith /api/article" \
    "id:100100,\
    phase:1,\
    pass,\
    nolog,\
    t:none,\
    chain"
    SecRule REQUEST_HEADERS:Cookie "@contains session_admin=" \
        "t:none,\
        ctl:ruleRemoveTargetById=941100;ARGS:content,\
        ctl:ruleRemoveTargetById=941110;ARGS:content"
```

```apache
# 场景：某接口固定用 JSON，且字段名含 SQL 关键字，触发 942xxx
# 中等粒度：移除单个目标（仍对该接口其他参数检测）
SecRuleUpdateTargetById 942100 "!ARGS:sql_template"
```

```apache
# 场景：确实需要全局关掉某条规则（最不推荐，必须写明原因与复核日期）
# 原因：xxx 客户端固定发送畸形 Header，CRS 920xxx 误报；2026-12-31 前复核
SecRuleRemoveById 920270
```

**第三步：验证排除生效**：

```bash
sudo nginx -t && sudo systemctl reload nginx
# 合法请求恢复 200
curl -sS -o /dev/null -w '%{http_code}\n' -X POST \
  -H 'Content-Type: application/json' \
  -d '{"content":"<p>正常文章内容</p>"}' https://www.example.com/api/article
# 同一接口的真实攻击仍应被拦（证明没有排除过头）
curl -sS -o /dev/null -w '%{http_code}\n' \
  "https://www.example.com/api/article?q=1'%20OR%20'1'='1"
```

> **排除原则**：能按 URI + 参数 + 条件（Cookie/IP/方法）三重收敛，就不要用 `SecRuleRemoveById`；每一条排除都要写注释说明「业务原因 + 复核日期」，并进版本库。排除规则本身是安全债务，需要定期清理。

### 6.9 Step 8：可观测性与告警

**日志管道**：

```
audit.log (JSON) ─┐
error.log (info) ─┼→ Vector / Fluent Bit → Loki / Elasticsearch → Grafana
access.log (waf) ─┘
```

`config/logrotate-waf` 给出了切割配置（WAF 审计日志在高攻击量下增长极快，不切割会打满 `/var/log` 分区，进而导致 Nginx 无法写日志）。

**必须监控的指标**：

| 指标 | 含义 | 告警阈值建议 |
| --- | --- | --- |
| 阻断率 = 403 / 总请求 | 突然升高可能是攻击，也可能是**误报** | 环比 > 3 倍 |
| Top rule id 变化 | 出现新规则 ID 集中告警 → 新攻击手法或新误报 | 单一 ID 占比 > 30% |
| WAF 层 P95/P99 延迟 | 规则变多 / PL 提高 / ReDoS 的直观信号 | P99 > 基线 2 倍 |
| `upstream_response_time` 与 `request_time` 差值 | 差值即 WAF 引入的额外耗时 | > 20ms 需排查 |
| 5xx 与 `SecRuleEngine` 内部错误（`MSC_*`） | 引擎自身异常 | 出现即告警 |
| audit.log 磁盘增长速率 | 容量规划 | 日增 > 分区 20% |
| WAF 节点 CPU / 内存 | 规则引擎是 CPU 密集型 | CPU > 70% 持续 5min |

Grafana/Loki 告警规则示例（LogQL）：

```logql
# 5 分钟内阻断量突增
sum(count_over_time({job="nginx",file="waf-access.log"} | json | status="403" [5m]))
  > 3 * sum(count_over_time({job="nginx",file="waf-access.log"} | json | status="403" [5m] offset 1h))
```

### 6.10 Step 9：性能与容量

**开启前后对比压测**（必须做，不要凭感觉）：

```bash
# 安装压测工具
# 【Debian 系】 sudo apt install -y wrk apache2-utils
# 【RHEL 系】   sudo dnf install -y wrk httpd-tools

# WAF off 基线
wrk -t4 -c200 -d60s --latency https://www.example.com/ > /tmp/baseline.txt

# WAF on 后重测
wrk -t4 -c200 -d60s --latency https://www.example.com/ > /tmp/with-waf.txt

# 对比 QPS / P99
grep -E 'Requests/sec|99%' /tmp/baseline.txt /tmp/with-waf.txt
```

**常见性能杠杆（按收益排序）**：

1. 静态资源 location 关闭 `SecResponseBodyAccess`（响应体缓冲是最贵的操作之一）；
2. 从 PL1 起步，不要一上来 PL2/PL3；
3. 用 RE2/Hyperscan 构建替代回溯型 PCRE2（同时解决 ReDoS）；
4. 合理设置 `SecRequestBodyLimit` / `SecResponseBodyLimit`，避免大 body 全量缓冲；
5. 审计日志用 `Concurrent`（每事务一文件）或异步管道，`Serial` 在高负载下会串行写；
6. 只对动态路径 `modsecurity on`，健康检查、静态 CDN 回源路径直接 `modsecurity off`；
7. WAF → 源站开启 `keepalive`，减少握手开销；
8. 规则集更新后复测——CRS 4 的规则数量与正则复杂度每次发布都在变化。

> 以上是经验方向，**具体数值必须以你自己环境的压测结果为准**，不要照搬任何「某配置能到 X QPS」的结论。

### 6.11 Step 10：高可用与回滚

**高可用**：至少两个 WAF 节点，前面用 LVS/keepalived VIP 或云负载均衡，健康检查指向 `/health`（该 location 设 `modsecurity off`，避免健康检查被规则影响）。配置用 Ansible/Salt 或本仓库的 git 仓库统一分发，保证两节点规则集版本一致。

**回滚脚本**（`scripts/rollback.sh`）：

```bash
#!/usr/bin/env bash
set -Eeuo pipefail
BACKUP_DIR=$(cat /root/waf-backup/LAST)
[[ -d "$BACKUP_DIR/nginx" ]] || { echo "备份不存在: $BACKUP_DIR" >&2; exit 1; }

echo "⚠️ 即将回滚 Nginx 配置到 $BACKUP_DIR"
cp -a "$BACKUP_DIR/nginx/." /etc/nginx/
if ! nginx -t; then
    echo "回滚后 nginx -t 失败，请人工介入" >&2
    exit 1
fi
systemctl reload nginx
echo "回滚完成"
systemctl status nginx --no-pager
```

**三级应急**：

| 级别 | 动作 | 生效时间 |
| --- | --- | --- |
| L1 误报激增 | 抬高 `tx.inbound_anomaly_score_threshold` 至 100 + reload | 秒级 |
| L2 WAF 导致 5xx | `modsecurity off;` + `nginx -t && reload` | 秒级 |
| L3 配置整体损坏 | `scripts/rollback.sh` 还原备份 | 十秒级 |
| L4 节点宕机 | 负载均衡摘除 / VIP 漂移 | 依赖健康检查 |

### 6.12 附：Docker Compose 快速验证环境

生产不建议直接用容器跑 WAF（网络与证书管理更复杂），但**学习、规则回归、CRS 升级预检**非常适合。见 `docker/docker-compose.yml`：

```yaml
services:
  waf:
    image: owasp/modsecurity-crs:nginx
    ports: ["8080:8080"]
    environment:
      - MODSEC_RULE_ENGINE=DetectionOnly
      - PARANOIA=1
      - ANOMALY_INBOUND=100
      - ANOMALY_OUTBOUND=100
      - BACKEND=http://app:80
    volumes:
      - ../config/custom-rules.conf:/etc/modsecurity.d/custom-rules.conf:ro
    depends_on: [app]
  app:
    image: nginxdemos/hello:latest
```

```bash
cd docker && docker compose up -d
curl -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:8080/?id=1'%20OR%201=1"
```

> 容器镜像内的环境变量名与配置路径请以**你拉取的镜像版本文档**为准，不同 tag 差异较大。

---

## 7. 规则编写实战：5 条可直接用的规则

完整文件见 `config/custom-rules.conf`。规则 ID 建议使用 `100000–199999` 私有段，避免与 CRS 的 9xxxxx 冲突。

### 7.1 拦截已知扫描器 UA

```apache
SecRule REQUEST_HEADERS:User-Agent \
    "@pmFromFile scanners-user-agents.txt" \
    "id:100001,\
    phase:1,\
    deny,status:403,\
    t:none,t:lowercase,\
    msg:'Blocked known scanner User-Agent',\
    logdata:'UA=%{MATCHED_VAR}',\
    tag:'attack-reputation-scanner',\
    severity:'WARNING'"
```

`@pmFromFile` 走 Aho-Corasick / Hyperscan 多模式匹配，比几十条 `@contains` 规则高效得多。

### 7.2 虚拟补丁：Log4Shell 类 JNDI 载荷（抗编码变形）

```apache
SecRule REQUEST_URI|ARGS|REQUEST_HEADERS|REQUEST_BODY \
    "@rx (?i)\$\{(?:jndi|env|sys|lower|upper):|%24%7b(?:jndi|env):|\$\{::-j" \
    "id:100002,\
    phase:2,\
    deny,status:403,\
    t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:lowercase,\
    msg:'Virtual patch: JNDI/expression injection pattern',\
    logdata:'Matched: %{MATCHED_VAR} in %{MATCHED_VAR_NAME}',\
    tag:'attack-rce',tag:'virtual-patch',\
    severity:'CRITICAL'"
```

要点：变换链先解码再匹配，覆盖 `${jndi:`、`%24%7bjndi:`、`&#36;{jndi:` 等变形；同时匹配 URI、参数、头和原始 body，避免只查 `ARGS` 漏掉 JSON/XML body 里的键。

> **务必登记到期日**：这是临时规避，组件升级后删除本规则并在变更记录中闭环。

### 7.3 正向模型：关键接口参数白名单

```apache
# /api/order/{id} 的 id 必须是 1-20 位纯数字，否则拒绝（正向安全模型）
SecRule REQUEST_FILENAME "@rx ^/api/order/([^/]+)$" \
    "id:100003,\
    phase:1,\
    pass,\
    t:none,\
    capture,\
    chain"
    SecRule TX:1 "!@rx ^[0-9]{1,20}$" \
        "t:none,deny,status:400,msg:'order id must be numeric, length 1-20'"
```

`capture` + `TX:1` 取第一个捕获组，是写「正向约束」的常用手法。这类规则几乎不会被绕过，因为它不猜攻击长什么样，只规定合法输入长什么样。

### 7.4 基于 IP 集合的 CC / 爆破防护

```apache
# 每 IP 初始化集合（需 SecDataDir 可写；无 LMDB 时集合在进程内存中）
SecAction \
    "id:100010,phase:1,pass,nolog,\
     initcol:ip=%{remote_addr},\
     setvar:ip.req_counter=+1,\
     expirevar:ip.req_counter=60"

# 60 秒内超过 300 次请求，且请求的是登录接口 → 403
SecRule IP:req_counter "@gt 300" \
    "id:100011,\
    phase:1,\
    deny,status:429,\
    t:none,\
    chain"
    SecRule REQUEST_URI "@beginsWith /api/login" \
        "t:none,msg:'Login brute-force rate limit exceeded for %{REMOTE_ADDR}'"
```

> 注意：`IP` 集合在 Nginx 多 worker 进程下，非 LMDB 后端是**进程内**的，计数会被分摊。生产高频限流请用 Nginx `limit_req` 或 Redis 统一计数，这条规则适合作为补充与审计。

### 7.5 条件排除（最小范围）

```apache
# 文件上传接口的二进制字段名触发 942xxx 误报，只对该 URI + 该参数排除
SecRule REQUEST_URI "@beginsWith /api/upload" \
    "id:100020,phase:1,pass,nolog,t:none,\
     ctl:ruleRemoveTargetById=942100;ARGS:file,\
     ctl:ruleRemoveTargetById=932150;ARGS:file"
```

### 7.6 写规则的六条纪律

1. `id` 全局唯一，私有段自己规划，写进版本库；
2. 第一条变换永远写 `t:none`，否则会继承 `SecDefaultAction` 的变换，结果难以预期；
3. `msg` / `tag` / `severity` / `logdata` 必填，否则日志出来无法定位、无法聚合；
4. 用 `chain` 表达「与」，用 `ctl:ruleRemoveTarget*` 表达「排除」，不要滥用 `SecRuleRemoveById`；
5. 正则避免嵌套量词 `(a+)+`、`(.*)*`，上线前用长串输入测一次回溯；
6. 每条规则都要有对应的**正例（合法请求 200）与负例（攻击 403）**回归用例，进 CI。

---

## 8. 运维手册与排障 FAQ

| 现象 | 诊断命令 | 常见根因 | 修复 |
| --- | --- | --- | --- |
| `nginx -t` 报 `unknown directive "modsecurity"` | `nginx -T \| grep -i modsec`；`ls /etc/nginx/modules-enabled/` | 模块未加载 / `.so` 路径不对 | 确认 `load_module`，检查 ABI 版本 |
| 启动时报 `Unknown directive IncludeOptional` | `grep -rn IncludeOptional /etc/nginx/` | CRS 包生成的 `.load` 用了 v2 指令 | 改成 `Include` |
| 有 `ModSecurity: Warning` 但请求仍是 200 | `grep SecRuleEngine /etc/nginx/modsecurity.conf` | `DetectionOnly` 或阈值被抬高 | 观察期属正常；上线时改 `On`、降阈值 |
| 返回 403 但审计日志没有记录 | `grep SecAuditEngine /etc/nginx/modsecurity.conf` | `SecAuditEngine Off` 或 `RelevantOnly` + 状态正则未匹配 | 改 `RelevantOnly` 且确认 `SecAuditLogRelevantStatus` |
| 后端看到的全是 WAF 的 IP | `tcpdump -i lo -nn port 8080 -A \| head` | 未透传客户端 IP | `proxy_set_header X-Forwarded-For`；后端 `set_real_ip_from` / `real_ip_header` |
| 上传大文件 413/400 | `grep -i 'request body' /var/log/nginx/waf-error.log` | `SecRequestBodyLimit` / `client_max_body_size` 过小 | 两处同步调整，并评估绕过风险 |
| 中文 / emoji 请求被拦 | `grep '\[id "920' error.log` | 字符集白名单、非法 UTF-8 判定 | 检查 `SecUnicodeMapFile`、CRS 920xxx 字符集配置，收敛排除 |
| 高并发 CPU 飙高、P99 恶化 | `top -H -p $(pidof nginx)`；`perf top` | 正则回溯、PL 过高、响应体全量缓冲 | 降 PL、静态路径关响应检查、`SecPcreMatchLimit`、换 RE2/Hyperscan |
| 审计日志里全是 `{"error":"...JSON support"}` | `head -1 /var/log/modsecurity/audit.log` | 编译时未启用 YAJL | 装 `libyajl-dev`/`yajl-devel` 重编译，或改回 `Native` |
| CRS 升级后排除规则失效 | `grep -rn 'ruleRemove' /etc/nginx/owasp-crs/` | CRS 4 规则 ID 变动、插件架构、压缩检查规则合并（如 950010–956010 → 950020） | 按新版 `CHANGES` 逐条复核排除规则 ID |
| 攻击绕过未被拦 | 抓包对比 WAF 与后端看到的 body | 解析差异（HPP、Content-Type、chunked、走私） | 见第 4 节，优先升级到 CRS ≥ 4.30.0 / 4.25.2 LTS |
| WAF 节点宕机全站不可用 | `systemctl status nginx`；`journalctl -u nginx -n 100` | 单点 | 双节点 + VIP + 健康检查；L2/L3 应急流程 |

**日常巡检清单**：

```bash
# 每日
nginx -t
systemctl is-active nginx
df -h /var/log
tail -n 50 /var/log/nginx/waf-error.log | grep -ci 'ModSecurity'

# 每周：Top 命中规则、阻断率、误报候选
jq -r '.transaction.messages[]?.details.ruleId // empty' /var/log/modsecurity/audit.log \
  | sort | uniq -c | sort -rn | head -20

# 每月：规则集与引擎版本、排除规则复核、回滚演练
nginx -v
cat /etc/nginx/owasp-crs/VERSION 2>/dev/null || ls /etc/nginx/owasp-crs
grep -c 'SecRuleRemoveById' /etc/nginx/owasp-crs/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
```

**变更纪律**：规则集升级 → 先在 Docker 回归环境跑 `verify-waf.sh` → 镜像流量观察 → 灰度单节点 → 全量。任何 `SecRuleEngine On` 的变更都要有回滚人在场。

---

## 9. 安全边界与合规

- **授权范围**：本文所有检测、验证、压测命令仅可用于你自己拥有或已获书面授权的系统。不对第三方系统发起扫描、注入或绕过测试。
- **最小权限**：WAF 进程以非 root 运行；证书私钥 `0600`，仅 nginx 主进程可读；`SecTmpDir` / `SecDataDir` 设为私有目录（不要用 `/tmp` 作为长期生产配置——官方推荐配置也明确提示了这一点）。
- **审计日志含敏感数据**：`SecAuditLogParts ABIJDEFHZ` 会记录请求头、请求体（含可能的密码、token、身份证号）。必须设置文件权限、访问控制、留存周期与脱敏策略；不要把它同步到公共日志平台而不过滤。
- **密钥不进 git**：本仓库所有配置用占位域名与占位路径，`.gitignore` 已排除 `*.key`、`*.pem`、`secrets/` 与真实日志。
- **规则即安全资产**：自定义规则、排除规则、阈值调整都要进版本库、走 Code Review、写清业务原因与复核日期。
- **纵深防御**：WAF 是补偿控制，不替代参数化查询、输出编码、鉴权、依赖升级与最小权限。

---

## 10. 总结与参考

**五条关键结论**：

1. **可见性决定上限**：WAF 必须终止 TLS、正确解析 body，否则规则再全也是摆设。`SecRequestBodyAccess On` 和显式 `SecRequestBodyLimitAction Reject` 是最容易被漏掉的两行。
2. **解析差异是绕过的根因**：WAF 与后端对同一字节流理解不一致，就有了双重编码、HPP、Content-Type 混淆、请求走私。理解这一点，比背 20 种绕过 payload 有用得多。
3. **异常评分比直接 deny 更适合生产**：它让「观察期 → 收敛阈值 → 阻断」成为可能，也是唯一能兼顾日志完整性与误报可控性的模型。
4. **上线顺序比配置本身更重要**：`DetectionOnly` + 高阈值 → 收集日志 → 最小范围排除 → 逐档降阈值 → `On`。任何跳步都会把安全项目变成业务事故。
5. **WAF 是争取时间的补偿控制**，不是漏洞的根治手段。把省下来的时间用在修代码上。

**官方参考**：

- ModSecurity 官方文档（安装 / 分发包 / 参考手册）：<https://modsecurity.org/docs/>
- libModSecurity v3 with NGINX：<https://modsecurity.org/docs/2-installation/2-2-libmodsecurity-v3-nginx>
- Building libModSecurity v3 from source：<https://modsecurity.org/docs/2-installation/2-1-building-libmodsecurity/>
- ModSecurity Reference Manual（配置指令）：<https://modsecurity.org/docs/3-reference-manual/3-2-configuration-directives/>
- OWASP CRS 官网与文档：<https://coreruleset.org/> 、<https://coreruleset.org/docs/>
- CRS GitHub（CHANGES / crs-setup.conf.example / 发布包）：<https://github.com/coreruleset/coreruleset>
- CRS 插件注册中心（CRS 4 应用排除包）：<https://github.com/coreruleset/plugin-registry>
- OWASP Top 10：<https://owasp.org/www-project-top-ten/>
- Nginx 动态模块与 `ngx_http_modsecurity_module`：<https://nginx.org/en/docs/>
- HTTP/1.1 消息解析与请求走私相关：RFC 9112（原 RFC 7230）

---

> **免责声明**：文中命令与配置基于 2026-12-03 核实的官方版本与文档编写，但发行版仓库版本、镜像 tag、业务参数形态各不相同，所有命令在**预发环境验证通过后再上生产**。文中标注「以实际输出为准」处请勿照抄。任何配置变更请先备份并准备回滚。
