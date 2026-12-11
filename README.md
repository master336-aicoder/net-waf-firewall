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

---

# 关于作者

> 源码猿（master336）—— 一个把「踩过的坑」写成「别人脚下的路」的技术作者。

## 一句话介绍

**源码猿（master336）**，现就职于**某公司**，担任**高级技术架构师 / 产品售前专家**（腾讯云开发者社区认证）。长期深耕 Java 后端与分布式架构，近年将主要精力投向 **AI Agent、大模型私有化部署与工程化落地**，坚持用「能跑通、可复现、讲原理」的标准写每一篇文章。

## 身份与平台

| 平台 | 主页 | 身份 / 荣誉 |
| --- | --- | --- |
| CSDN 博客 | [master336.blog.csdn.net](https://master336.blog.csdn.net) | 人工智能领域**新星创作者**，原力等级 **298**，累计获赞 **461** 次、评论 **86** 条 |
| 腾讯云开发者社区 | [cloud.tencent.com/developer/user/1558800](https://cloud.tencent.com/developer/user/1558800) | 认证作者 · 某公司｜高级技术架构师、产品售前专家 |

## 技术视野

作者的写作版图横跨「从底层到应用、从传统工程到 AI 原生」的完整链路：

- **后端与架构**：Java、Spring / SpringBoot / SpringCloud、微服务架构、Maven
- **数据与存储**：MySQL、Redis、PostgreSQL、Greenplum、GaussDB、ETL 与大数据处理
- **运维与基础设施**：Linux、Nginx、操作系统、网络协议（TCP/UDP、HTTP/HTTPS、OSI 七层模型）、RabbitMQ
- **前端与客户端**：JavaScript、CSS、Vue.js、HTML、Android、微信小程序
- **AI 与智能化**：机器学习、NLP、图像处理、数据分析、AIGC
- **AI 工程化（近期主线）**：AI Agent 架构与多智能体协同、Ollama / ComfyUI 私有大模型部署、MCP 协议、Skill 资产化、大模型评测与上下文召回

## 写作风格

不同于「Hello World 式」的速食教程，作者的文章有三个鲜明特点：

1. **讲透原理** —— 不满足于告诉你「怎么做」，更在意解释「为什么这么做」；
2. **给出可落地的工程** —— 完整目录结构、核心代码、硬件选型、避坑清单，拿来就能改；
3. **有数据、有出处** —— 明确区分哪些是实测、哪些是预测、哪些不可横向比较，拒绝拍脑袋结论。

近期在腾讯云开发者社区连续产出《用 CodeArts 把一个自托管云相册真正做完》《Ollama 私有大模型部署与生态配置完全指南》《从零构建 AI Agent：一份写给工程师的深度开发指南》《一次讲透 HTTP 与 HTTPS》等长文，几乎保持日更节奏。

## 联系方式

- CSDN：[https://master336.blog.csdn.net](https://master336.blog.csdn.net)
- 腾讯云开发者社区：[https://cloud.tencent.com/developer/user/1558800](https://cloud.tencent.com/developer/user/1558800)

---

## ☕ 支持作者

看到这里，说明你已经陪我读到了文章的最后。

如果这些文字曾经帮你**少踩一个坑、少熬一个夜、少走一次弯路**，那它就是有价值的。写作这件事，靠的不只是兴趣，还有一台够用的机器、几个付费的实验环境、以及愿意花在查证与实测上的时间。

**你的每一份支持，都会变成下一篇文章里的一个真实实验、一次更深入的拆解。**

> 不用有压力 —— 一杯咖啡的钱，就足够让我开心很久。
> 当然，一个点赞、一条评论、一次转发，同样是最好的鼓励。

### 打赏渠道

<div align="center">

| 微信支付 | 支付宝 |
| :---: | :---: |
| ![微信支付二维码](images/wx.png) | ![支付宝二维码](images/zfb.jpg) |
| *推荐使用微信支付* | *支持信用卡 / 花呗付款* |

</div>

### 不打烊的支持方式

如果不方便打赏，下面这些同样珍贵：

- 👍 **点赞** —— 让更多人看到这篇内容
- ⭐ **收藏** —— 下次要用时能第一时间找到
- 💬 **评论** —— 你的问题常常是下一篇选题的起点
- 🔗 **转发** —— 把有用的东西分享给需要的朋友

感谢每一位读到这里的人。我们下篇文章见。

---

*Made with ❤️ by 源码猿（master336）*
