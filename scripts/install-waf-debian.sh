#!/usr/bin/env bash
# ==============================================================================
# 【Debian 系】Ubuntu 24.04/26.04 LTS、Debian 12/13 的 WAF 安装脚本
#
# 做  什么：备份 → 安装 libnginx-mod-http-modsecurity + 依赖 → 部署 CRS 4
#          → 以 DetectionOnly + 高异常阈值启动 → nginx -t 验证
# 不做什么：不开启阻断、不改动现有 server 块、不自动启用示例站点、不删除任何文件
#
# 用法：sudo bash scripts/install-waf-debian.sh
# 前置：系统已安装 nginx 且能正常启动；已阅读 docs/waf-deep-dive.md §6.0
# ==============================================================================
set -Eeuo pipefail

CRS_VER="${CRS_VER:-4.30.0}"          # 生产求稳可改为 4.25.2（LTS）
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="/root/waf-backup/$(date +%Y%m%d-%H%M%S)"

log()  { printf '\n\033[1;32m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\n\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

# ---- 0. 前置检查 -------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "请用 root 运行（sudo bash $0）"
command -v nginx >/dev/null 2>&1 || die "未找到 nginx，请先安装并确认可正常启动"
command -v curl  >/dev/null 2>&1 || apt-get install -y curl >/dev/null

. /etc/os-release
log "系统: ${PRETTY_NAME:-unknown}"
log "Nginx: $(nginx -v 2>&1)"
case "${ID:-}${ID_LIKE:-}" in
    *debian*|*ubuntu*) : ;;
    *) warn "当前系统看起来不是 Debian 系，RHEL 系请用 install-waf-rhel.sh" ;;
esac

# ---- 1. 备份（任何改动之前）-------------------------------------------------
log "备份 /etc/nginx → $BACKUP_DIR"
mkdir -p "$BACKUP_DIR"
cp -a /etc/nginx "$BACKUP_DIR/nginx"
nginx -T > "$BACKUP_DIR/nginx-T.before" 2>&1 || true
printf '%s\n' "$BACKUP_DIR" > /root/waf-backup/LAST
echo "回滚命令：sudo bash $REPO_ROOT/scripts/rollback.sh"

# ---- 2. 安装发行版包 ---------------------------------------------------------
# 说明：发行版的 modsecurity-crs 包通常是 CRS 3.3.x（已 EOL）。
# 这里只用它的引擎/连接器与 unicode.mapping；规则集改用官方 CRS 4 tarball。
log "安装 ModSecurity 连接器与依赖"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    nginx \
    libnginx-mod-http-modsecurity \
    libmodsecurity3 \
    modsecurity-crs \
    ca-certificates curl tar

if ! nginx -T 2>&1 | grep -qi 'modsecurity'; then
    warn "未检测到模块加载，检查 /etc/nginx/modules-enabled/ 下的 .conf"
fi

# ---- 3. 目录与文件 -----------------------------------------------------------
log "部署引擎与 CRS 配置"
install -d -m 0750 /var/log/modsecurity
install -d -m 0750 /var/tmp/modsecurity
install -d -m 0755 /etc/modsecurity.d
install -d -m 0755 /etc/nginx/owasp-crs

cp "$REPO_ROOT/config/modsecurity.conf"          /etc/nginx/modsecurity.conf
cp "$REPO_ROOT/config/modsecurity_includes.conf" /etc/nginx/modsecurity_includes.conf
cp "$REPO_ROOT/config/custom-rules.conf"         /etc/modsecurity.d/custom-rules.conf
cp "$REPO_ROOT/config/scanners-user-agents.txt"  /etc/modsecurity.d/scanners-user-agents.txt
cp "$REPO_ROOT/config/logrotate-waf"             /etc/logrotate.d/waf

# 示例站点：只放一份 .disabled，绝不自动启用（含占位域名/证书，启用会启动失败）
cp "$REPO_ROOT/config/nginx.conf.example" /etc/nginx/conf.d/waf-site.conf.example.disabled

# ---- 4. 下载官方 CRS 4 ------------------------------------------------------
if [[ ! -f /etc/nginx/owasp-crs/rules/REQUEST-901-INITIALIZATION.conf ]]; then
    log "下载 OWASP CRS v${CRS_VER}"
    cd /tmp
    curl -fsSL -o "crs-${CRS_VER}.tar.gz" \
        "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VER}.tar.gz"
    tar xzf "crs-${CRS_VER}.tar.gz"
    cp -a "coreruleset-${CRS_VER}/." /etc/nginx/owasp-crs/
else
    log "检测到已有 CRS 规则目录，跳过下载（如需升级请手动替换）"
fi

cd /etc/nginx/owasp-crs
[[ -f crs-setup.conf ]] || cp crs-setup.conf.example crs-setup.conf

# CRS 4 不再内置应用排除包，需自建这两个空文件
touch rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
touch rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf

# 追加观察期调优片段（仅当尚无生效的 900110 时）
if ! grep -qE '^[[:space:]]*SecAction.*id:900110' crs-setup.conf; then
    log "写入观察期调优（PL=1，阈值 100/100）"
    cat "$REPO_ROOT/config/crs-setup.conf.example" >> crs-setup.conf
fi

# ⚠️ 官方坑：libModSecurity v3 不支持 IncludeOptional
if grep -rq 'IncludeOptional' /etc/nginx/owasp-crs/ /etc/nginx/modsecurity_includes.conf 2>/dev/null; then
    warn "检测到 IncludeOptional，替换为 Include"
    grep -rl 'IncludeOptional' /etc/nginx/owasp-crs/ /etc/nginx/modsecurity_includes.conf \
        | xargs -r sed -i 's/IncludeOptional/Include/g'
fi

# ---- 5. 权限与校验 -----------------------------------------------------------
chown -R root:root /etc/nginx/owasp-crs /etc/modsecurity.d
chown www-data:adm /var/log/modsecurity /var/tmp/modsecurity 2>/dev/null || true
chmod 0640 /etc/nginx/modsecurity.conf

# unicode.mapping 是 t:urlDecodeUni 的依赖，缺了会导致启动失败
if [[ ! -f /etc/nginx/unicode.mapping ]]; then
    find /usr /etc -name unicode.mapping -type f -print -quit 2>/dev/null \
        | xargs -r -I{} cp {} /etc/nginx/unicode.mapping
fi
[[ -f /etc/nginx/unicode.mapping ]] || warn "未找到 unicode.mapping，请手动放置到 /etc/nginx/"

log "校验配置"
if ! nginx -t; then
    die "nginx -t 失败，执行回滚：sudo bash $REPO_ROOT/scripts/rollback.sh"
fi

log "reload nginx（仅加载模块与规则，不改现有站点）"
systemctl reload nginx

# ---- 6. 完成 -----------------------------------------------------------------
cat <<EOF

==============================================================
 安装完成（当前为【观察期】）
   SecRuleEngine      = DetectionOnly
   异常评分阈值       = 100 / 100
   Paranoia Level     = 1
   备份目录           = $BACKUP_DIR
   审计日志           = /var/log/modsecurity/audit.log
   示例站点(未启用)   = /etc/nginx/conf.d/waf-site.conf.example.disabled
==============================================================

下一步（顺序不可跳）：
 1) 按业务修改示例站点，重命名为 waf-site.conf 并 nginx -t && systemctl reload nginx
 2) 观察 24~72h：tail -f /var/log/nginx/waf-error.log
 3) 回归验证：BASE_URL=https://your-domain MODE=detect bash $REPO_ROOT/scripts/verify-waf.sh
 4) 误报调优：见 docs/waf-deep-dive.md §6.8
 5) 切阻断：把 /etc/nginx/modsecurity.conf 的 SecRuleEngine 改为 On，阈值降到 5/4

应急回滚：sudo bash $REPO_ROOT/scripts/rollback.sh
==============================================================
EOF
