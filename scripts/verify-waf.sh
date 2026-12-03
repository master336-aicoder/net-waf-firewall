#!/usr/bin/env bash
# ==============================================================================
# WAF 回归验证脚本
#
# 用「正例（合法请求必须放行）」+「负例（攻击必须被拦 / 观察期必须留痕）」
# 双判定，能区分「真的被 WAF 拦了」和「只是碰巧 404 / 502」。
#
# 用法：
#   BASE_URL=https://your-domain MODE=block  ./scripts/verify-waf.sh
#   BASE_URL=https://your-domain MODE=detect ./scripts/verify-waf.sh
#   ./scripts/verify-waf.sh https://your-domain block
#
# MODE=block  : 攻击请求必须返回 WAF 拦截码（400/403/406/429/444）
# MODE=detect : 攻击请求必须正常放行（2xx/3xx），由审计日志确认规则已命中
# ==============================================================================
set -Eeuo pipefail

BASE_URL="${1:-${BASE_URL:-https://www.example.com}}"
MODE="${2:-${MODE:-block}}"
TIMEOUT="${TIMEOUT:-10}"
AUDIT_LOG="${AUDIT_LOG:-/var/log/modsecurity/audit.log}"

case "$MODE" in
    block|detect) : ;;
    *) echo "MODE 只能是 block 或 detect，当前值: $MODE" >&2; exit 2 ;;
esac

PASS=0
FAIL=0

green() { printf '\033[1;32m%s\033[0m' "$*"; }
red()   { printf '\033[1;31m%s\033[0m' "$*"; }

is_ok()      { [[ "$1" =~ ^2[0-9][0-9]$ ]] || [[ "$1" =~ ^3[0-9][0-9]$ ]]; }
is_blocked() { case "$1" in 400|403|406|429|444) return 0 ;; *) return 1 ;; esac; }

# run_case <名称> <benign|attack> <curl 参数...（最后一个是 URL）>
run_case() {
    local name="$1" kind="$2"; shift 2
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" "$@" 2>/dev/null)" \
        || code="000"

    local ok=1 detail=""
    case "$kind" in
        benign)
            if is_ok "$code"; then ok=0; else detail="期望 2xx/3xx（合法请求被误拦）"; fi
            ;;
        attack)
            if [[ "$MODE" == "block" ]]; then
                if is_blocked "$code"; then ok=0; else detail="期望 WAF 拦截码 400/403/406/429/444"; fi
            else
                if is_ok "$code"; then ok=0; else detail="观察期不应阻断，期望 2xx/3xx"; fi
            fi
            ;;
    esac

    if [[ $ok -eq 0 ]]; then
        printf '  [%s] %-22s code=%s\n' "$(green PASS)" "$name" "$code"
        PASS=$((PASS + 1))
    else
        printf '  [%s] %-22s code=%s  %s\n' "$(red FAIL)" "$name" "$code" "$detail"
        FAIL=$((FAIL + 1))
    fi
}

printf 'WAF 回归验证\n'
printf '  BASE_URL = %s\n' "$BASE_URL"
printf '  MODE     = %s\n' "$MODE"
printf '  TIMEOUT  = %ss\n\n' "$TIMEOUT"

# ---- 正例：任何阶段都必须放行 ----------------------------------------------
run_case "正常首页"            benign "$BASE_URL/"
run_case "带正常查询参数"       benign "$BASE_URL/search?q=hello%20world"
run_case "中文与 emoji 内容"    benign --get --data-urlencode 'q=订单查询 😀 select 商品' "$BASE_URL/search"
run_case "POST JSON 正常请求"   benign -X POST -H 'Content-Type: application/json' \
                                      -d '{"q":"hello world"}' "$BASE_URL/search"

# ---- 负例：典型攻击特征 -----------------------------------------------------
run_case "SQL 注入"            attack "$BASE_URL/?id=1%27%20OR%20%271%27%3D%271"
run_case "UNION SELECT"        attack "$BASE_URL/?id=1%20UNION%20SELECT%201,2,3--"
run_case "XSS"                 attack "$BASE_URL/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
run_case "路径遍历"            attack "$BASE_URL/?file=../../../../etc/passwd"
run_case "命令注入"            attack "$BASE_URL/?cmd=cat%20/etc/passwd"
run_case "JNDI / Log4Shell"    attack "$BASE_URL/?x=%24%7Bjndi%3Aldap%3A%2F%2F127.0.0.1%2Fa%7D"
run_case "扫描器 User-Agent"   attack -A 'sqlmap/1.8' "$BASE_URL/"
run_case "双重编码变形"        attack "$BASE_URL/?id=%2527%20OR%201=1--"

# ---- 汇总 -------------------------------------------------------------------
printf '\n%s\n' '----------------------------------------'
printf 'PASS=%d  FAIL=%d\n' "$PASS" "$FAIL"

if [[ -r "$AUDIT_LOG" ]]; then
    printf '审计日志: %s (%s bytes)\n' "$AUDIT_LOG" "$(wc -c < "$AUDIT_LOG")"
    if [[ "$MODE" == "detect" ]]; then
        printf '提示: 观察期请确认审计日志中有上述请求的规则命中记录，例如：\n'
        printf '  tail -n 20 %s | grep -o "ruleId[^,]*"\n' "$AUDIT_LOG"
    fi
else
    printf '审计日志不可读（%s），跳过日志检查\n' "$AUDIT_LOG"
fi
printf '%s\n' '----------------------------------------'

[[ $FAIL -eq 0 ]] || exit 1
printf '%s\n' "$(green '全部通过')"
