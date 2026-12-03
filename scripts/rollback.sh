#!/usr/bin/env bash
# ==============================================================================
# WAF 应急回滚脚本
# 把 /etc/nginx 还原到最近一次安装脚本创建的备份
#
# 用法：sudo bash scripts/rollback.sh
#      sudo bash scripts/rollback.sh /root/waf-backup/20261203-104500   # 指定备份
# ==============================================================================
set -Eeuo pipefail

BACKUP_ROOT="/root/waf-backup"
TARGET="${1:-}"

if [[ -z "$TARGET" ]]; then
    [[ -f "$BACKUP_ROOT/LAST" ]] || { echo "未找到 $BACKUP_ROOT/LAST，请手动指定备份目录" >&2; exit 1; }
    TARGET="$(cat "$BACKUP_ROOT/LAST")"
fi

[[ -d "$TARGET/nginx" ]] || { echo "备份不存在或不完整: $TARGET/nginx" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "请用 root 运行" >&2; exit 1; }

printf '⚠️  即将把 /etc/nginx 还原为备份: %s\n' "$TARGET"
printf '    当前配置会先另存一份，以便再次回退\n'

# 回滚前再留一份现场，避免「回滚错了却回不去」
SNAPSHOT="${BACKUP_ROOT}/before-rollback-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$SNAPSHOT"
cp -a /etc/nginx "$SNAPSHOT/nginx"

cp -a "$TARGET/nginx/." /etc/nginx/

if ! nginx -t; then
    printf '回滚后 nginx -t 失败！现场快照: %s\n' "$SNAPSHOT" >&2
    printf '请人工检查 /etc/nginx，勿重启服务\n' >&2
    exit 1
fi

systemctl reload nginx
printf '回滚完成，nginx 已 reload\n'
systemctl --no-pager status nginx | head -12
printf '回滚前现场快照: %s\n' "$SNAPSHOT"
