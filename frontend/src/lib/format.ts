import type { RoutingMode } from '../types'

export function formatBytes(b: number): string {
  if (!b || b <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = b
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i === 0 ? 0 : v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[i]}`
}

export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`
}

/** Unix 秒 → HH:MM:SS(本地时间) */
export function formatClock(ts: number): string {
  if (!ts) return '--:--:--'
  return new Date(ts * 1000).toTimeString().slice(0, 8)
}

/** Unix 秒 → 「刚刚 / 5 分钟前 / 3 小时前 / 2 天前」 */
export function relativeTime(ts: number): string {
  if (!ts) return '尚未更新'
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts))
  if (diff < 45) return '刚刚'
  if (diff < 3600) return `${Math.round(diff / 60)} 分钟前`
  if (diff < 86400) return `${Math.round(diff / 3600)} 小时前`
  return `${Math.round(diff / 86400)} 天前`
}

/** `xray version` 的第一行很长(含构建信息)：界面只展示其中的版本号，如 26.11.9 */
export function shortVersion(v: string): string {
  const m = v.match(/\d+(?:\.\d+){1,3}/)
  return m ? m[0] : v.trim()
}

export function protoShort(p: string): string {
  switch (p.toLowerCase()) {
    case 'shadowsocks':
      return 'SS'
    case 'ssveil':
      return 'SSV'
    case 'hysteria2':
      return 'HY2'
    default:
      return p.toUpperCase()
  }
}

export const ROUTING_MODES: { value: RoutingMode; label: string; hint: string }[] = [
  { value: 'bypass_cn', label: '绕过大陆', hint: '国内 IP / 域名直连，其余走代理(推荐)' },
  { value: 'gfw_list', label: '黑名单', hint: '仅被墙的域名走代理，其余直连' },
  { value: 'global', label: '全局代理', hint: '除局域网外全部走代理' },
  { value: 'direct', label: '全直连', hint: '不走代理，仅保留透明代理框架(调试用)' },
]

export function routingLabel(m: RoutingMode): string {
  return ROUTING_MODES.find((x) => x.value === m)?.label ?? m
}

/** 节点延迟的色调：用于胶囊底色 / 文字色 */
export function delayTone(ms: number): 'ok' | 'warn' | 'orange' | 'bad' {
  if (ms < 0) return 'bad'
  if (ms < 150) return 'ok'
  if (ms < 380) return 'warn'
  return 'orange'
}

/** 订阅链接里常带 token：列表里只露出域名，完整地址放在悬停提示里 */
export function urlHost(u: string): string {
  try {
    return new URL(u).host
  } catch {
    return u.slice(0, 40)
  }
}

export function clampInt(v: unknown, lo: number, hi: number, def: number): number {
  const n = Math.round(Number(v))
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : def
}

/** 日志行的严重程度(用于着色)：Xray 的 [Error]/[Warning] 标记，以及面板自己输出的中文关键字 */
export function logTone(line: string): 'bad' | 'warn' | '' {
  if (/\[(error|fatal|panic)\]|\bpanic\b|失败|错误|异常|熔断/i.test(line)) return 'bad'
  if (/\[warning\]|\bwarn(ing)?\b|警告|回退|重试/i.test(line)) return 'warn'
  return ''
}

/** Unix 秒 → 「2026-12-04 15:30」 */
export function formatDateTime(ts: number): string {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}
