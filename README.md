# net-waf-firewall

> WAF（Web 应用防火墙）深度科普技术博客 + 可直接落地的生产实施代码库

本仓库包含两部分：

1. **[`docs/waf-deep-dive.md`](docs/waf-deep-dive.md)** —— 深度科普主文章，覆盖概念边界、HTTP 解析与规范化原理、规则引擎与异常评分、WAF 绕过根因（解析差异）、方案选型、以及一次**可灰度、可观测、可回滚**的生产落地全过程。
2. **`config/` `scripts/` `docker/`** —— 文章中引用到的全部配置片段、安装脚本、回归验证脚本、回滚脚本与本地验证环境，均可直接使用。

> 版本基线核实于 **2026-12-03**：libModSecurity v3 **3.0.17**、ModSecurity-nginx connector **v1.0.4**、OWASP CRS **4.30.0** stable / **4.25.2 LTS**（CRS 3.3.x 已 EOL）。

---

## 目录结构

```
.
├── README.md
├── docs/
│   └── waf-deep-dive.md              # 深度科普主文章（长篇，含 4 张 mermaid 图与 60+ 命令/配置块）
├── config/
│   ├── nginx.conf.example            # 完整 Nginx 接入配置（反代 / TLS / 限流 / 事务ID / 拦截页）
│   ├── modsecurity.conf              # libModSecurity v3 引擎基础配置
│   ├── modsecurity_includes.conf     # Include 顺序：引擎 → crs-setup → rules
│   ├── crs-setup.conf.example        # CRS 4 观察期调优片段（PL / 阈值 / bodyproc）
│   ├── custom-rules.conf             # 5 条自定义规则（扫描器 / 虚拟补丁 / 正向白名单 / CC / 排除）
│   ├── scanners-user-agents.txt      # @pmFromFile 数据源
│   └── logrotate-waf                 # 审计日志切割
├── scripts/
│   ├── install-waf-debian.sh         # Debian 系一键安装（Ubuntu / Debian）
│   ├── install-waf-rhel.sh           # RHEL 系一键安装（Rocky / AlmaLinux / EPEL）
│   ├── verify-waf.sh                 # 正例 / 负例回归验证
│   └── rollback.sh                   # 秒级回滚到备份配置
├── docker/
│   └── docker-compose.yml            # 本地规则回归 / CRS 升级预检环境
└── .gitignore
```

---

## 快速开始

### 路径一：本地验证环境（推荐先跑这个）

```bash
cd docker && docker compose up -d
BASE_URL=http://127.0.0.1:8080 MODE=detect ../scripts/verify-waf.sh
```

> 容器镜像的环境变量名与配置路径随 tag 变化，请以所拉镜像的文档为准。

### 路径二：发行版包安装（生产首选）

```bash
# 【Debian 系】Ubuntu 24.04/26.04、Debian 12/13
sudo bash scripts/install-waf-debian.sh

# 【RHEL 系】Rocky / AlmaLinux 8/9（需 EPEL）
sudo bash scripts/install-waf-rhel.sh
```

脚本会：确认系统版本 → 备份 `/etc/nginx` → 安装 `libnginx-mod-http-modsecurity`（或 `nginx-mod-modsecurity`）与 CRS → 部署本仓库配置 → 以 **`SecRuleEngine DetectionOnly` + 高异常阈值** 启动 → `nginx -t` 验证。

> **脚本不会自动开启阻断。** 这是刻意设计：WAF 上线的头号风险是误伤业务。

### 路径三：源码编译

见 [`docs/waf-deep-dive.md` §6.2 路线 B](docs/waf-deep-dive.md#62-step-1安装引擎与连接器)，包含双系依赖、GPG/SHA256 校验、`--with-compat` 动态模块编译、`ldconfig` 与 `MODSECURITY_INC` / `MODSECURITY_LIB` 说明。

---

## 上线流程（务必按顺序）

| 阶段 | `SecRuleEngine` | 异常阈值 | 目标 |
| --- | --- | --- | --- |
| ① 观察 | `DetectionOnly` | 100 / 100 | 无 5xx、延迟可接受、日志正常落盘 |
| ② 半阻断 | `On` | 100 / 100 | 验证 403 通路可用 |
| ③ 收敛 | `On` | 10 → 5 | 每降一档观察告警与业务反馈 |
| ④ 稳态 | `On` | 5 / 4 | 持续调优循环 |

```bash
# 每个阶段之后都跑一遍回归
BASE_URL=https://your-domain.example.com MODE=block ./scripts/verify-waf.sh

# 出问题时秒级回滚
sudo ./scripts/rollback.sh
```

误报调优方法（按 rule id 聚合 → 最小范围排除 → 回归验证）见主文章 §6.8。

---

## 安全与合规提示

- 所有检测 / 压测命令**仅可用于自己拥有或已获授权的系统**。
- 证书私钥权限 `0600`，**不要提交进 git**（`.gitignore` 已排除 `*.key` / `*.pem` / `secrets/`）。
- 审计日志 `SecAuditLogParts ABIJDEFHZ` 会记录请求体，可能含密码与 token，需设置访问控制、留存周期与脱敏。
- 自定义规则与排除规则属于安全资产，必须进版本库、走 Review、写明业务原因与复核日期。
- WAF 是**补偿控制**，不替代参数化查询、输出编码、鉴权与依赖升级。

---

## 参考

- ModSecurity 官方文档：<https://modsecurity.org/docs/>
- OWASP CRS：<https://coreruleset.org/> · <https://github.com/coreruleset/coreruleset>
- OWASP Top 10：<https://owasp.org/www-project-top-ten/>

---

## License

本仓库自研的脚本与配置示例采用 [MIT License](LICENSE)；其中引用的 ModSecurity / OWASP CRS 规则与配置遵循其上游的 Apache-2.0 许可。
