import { computed, reactive } from 'vue'
import { api, errMsg, onUnauthorized } from '../lib/api'
import { clampInt, routingLabel, shortVersion } from '../lib/format'
import { notify } from './ui'
import type {
  AppConfig,
  LogEntry,
  RoutingMode,
  SpeedtestDonePayload,
  SpeedtestStatus,
  StateResponse,
  TrafficSnapshot,
} from '../types'

// ───────────────────────── 登录态 ─────────────────────────
export const auth = reactive({
  checking: true,
  setupRequired: false,
  authenticated: false,
  /** 连不上后端等启动期错误 */
  error: '',
})

// ───────────────────────── 全局运行状态(服务端状态的镜像) ─────────────────────────
const HISTORY_POINTS = 90
const emptySpeedtest = (): SpeedtestStatus => ({ running: false, mode: '', total: 0, done: 0, testing: [] })
const emptyTraffic = (): TrafficSnapshot => ({ up_bps: 0, down_bps: 0, total_up: 0, total_down: 0 })

export const app = reactive({
  config: null as AppConfig | null,
  running: false,
  xrayVersion: '',
  lanIp: '',
  lanCidrs: [] as string[],
  lanIface: 'br-lan',
  hasGeo: false,
  cn4Count: 0,
  circuitOpen: false,
  delays: {} as Record<string, number>,
  delayErrors: {} as Record<string, string>,
  delayModes: {} as Record<string, string>,
  speedtest: emptySpeedtest(),
  /** 最近一次测速结束的汇总(节点页据此自动按延迟排序) */
  lastSpeedtest: null as (SpeedtestDonePayload & { at: number }) | null,
  traffic: emptyTraffic(),
  history: [] as { up: number; down: number }[],
  logs: [] as LogEntry[],
  sse: false,
  /** 正在执行的全局动作(防止重复点击)：toggle / restart ... */
  busy: '',
})

/**
 * 代理的三种状态：
 *  off        = 开关关闭，全屋直连
 *  on         = 开关开启且 Xray 在运行
 *  recovering = 开关开启但 Xray 没在运行(崩溃 / 刚开机)，后端正在自动拉起；连续失败 3 次会自动关闭回到直连
 */
export const proxyState = computed<'off' | 'on' | 'recovering'>(() => {
  const c = app.config
  if (!c || !c.proxy_enabled) return 'off'
  return app.running ? 'on' : 'recovering'
})

export function nodeNameOf(id?: string | null): string {
  if (!id) return ''
  return app.config?.nodes.find((n) => n.id === id)?.name || ''
}

export const activeNode = computed(() => {
  const c = app.config
  if (!c?.active_node_id) return null
  return c.nodes.find((n) => n.id === c.active_node_id) ?? null
})

// ───────────────────────── 状态加载 ─────────────────────────
function applyState(st: StateResponse) {
  app.config = st.config
  app.running = st.running
  app.xrayVersion = shortVersion(st.xray_version || '')
  app.lanIp = st.lan_ip || ''
  app.lanCidrs = st.lan_cidrs || []
  app.lanIface = st.lan_iface || 'br-lan'
  app.hasGeo = st.has_geo
  app.cn4Count = st.cn4_count || 0
  app.circuitOpen = st.circuit_open
  app.delays = st.delays || {}
  app.delayErrors = st.delay_errors || {}
  app.delayModes = st.delay_modes || {}
  app.speedtest = st.speedtest || emptySpeedtest()
  app.traffic = st.traffic || emptyTraffic()
}

let refreshInFlight: Promise<void> | null = null
/** 只刷新状态(不拉日志)。并发调用合并成一次请求 */
export function refreshState(): Promise<void> {
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        applyState(await api<StateResponse>('/api/state'))
      } catch {
        /* 网络抖动时忽略，下次事件 / 轮询会再同步 */
      } finally {
        refreshInFlight = null
      }
    })()
  }
  return refreshInFlight
}

export async function loadState() {
  applyState(await api<StateResponse>('/api/state'))
}

async function loadLogs() {
  const r = await api<{ logs: LogEntry[] }>('/api/logs')
  app.logs = r.logs || []
}

// ───────────────────────── SSE + 轮询兜底 ─────────────────────────
let es: EventSource | null = null
let refreshTimer: number | undefined
let pollTimer: number | undefined

function scheduleRefresh() {
  window.clearTimeout(refreshTimer)
  refreshTimer = window.setTimeout(() => void refreshState(), 400)
}

export function connectSse() {
  es?.close()
  es = new EventSource('/api/events')
  // 每次(重新)连上都同步一次：断线期间可能漏掉了测速进度等事件
  es.onopen = () => {
    app.sse = true
    void refreshState()
  }
  es.onerror = () => {
    app.sse = false
  }
  es.onmessage = (ev) => {
    try {
      handleEvent(JSON.parse(ev.data))
    } catch {
      /* 忽略无法解析的事件 */
    }
  }
}

function disconnectSse() {
  es?.close()
  es = null
  app.sse = false
}

function startPolling() {
  stopPolling()
  let tick = 0
  pollTimer = window.setInterval(() => {
    if (!auth.authenticated || document.hidden) return
    tick++
    // 「已启用但核心没在运行」= 后端正在自动恢复(或刚刚放弃)：加快同步，让界面尽快落到最终状态；
    // 平时每 30 秒对一次账，兜底 SSE 漏掉的变化
    if (proxyState.value === 'recovering' || tick % 6 === 0) void refreshState()
  }, 5000)
}

function stopPolling() {
  window.clearInterval(pollTimer)
  pollTimer = undefined
}

function handleEvent(msg: { event: string; data: any }) {
  const d = msg.data
  switch (msg.event) {
    case 'log':
      app.logs.push(d)
      if (app.logs.length > 1000) app.logs.splice(0, app.logs.length - 1000)
      break
    case 'traffic':
      app.traffic = d
      app.history.push({ up: d.up_bps, down: d.down_bps })
      if (app.history.length > HISTORY_POINTS) app.history.shift()
      break
    case 'status':
      app.running = d.running
      app.xrayVersion = shortVersion(d.xray_version || '')
      app.circuitOpen = d.circuit_open
      // 开关状态 / 活动节点以服务端为准：事件里的 active_node_id 在「停止」时是 null，不能直接采用
      scheduleRefresh()
      break
    case 'speedtest_start':
      app.speedtest = { running: true, mode: d.mode, total: d.ids.length, done: 0, testing: [...d.ids] }
      break
    case 'speedtest': {
      app.delays[d.node_id] = d.delay_ms
      if (d.mode) app.delayModes[d.node_id] = d.mode
      if (d.error) app.delayErrors[d.node_id] = d.error
      else delete app.delayErrors[d.node_id]
      const st = app.speedtest
      if (st.testing.includes(d.node_id)) {
        app.speedtest = { ...st, testing: st.testing.filter((i) => i !== d.node_id), done: st.done + 1 }
      }
      break
    }
    case 'speedtest_skip': {
      // 该节点不适用当前测速方式：保持它原有的结果，只结束「测试中…」并推进进度
      const st = app.speedtest
      if (st.testing.includes(d.node_id)) {
        app.speedtest = { ...st, testing: st.testing.filter((i) => i !== d.node_id), done: st.done + 1 }
      }
      break
    }
    case 'speedtest_done':
      onSpeedtestDone(d as SpeedtestDonePayload)
      break
  }
}

function onSpeedtestDone(d: SpeedtestDonePayload) {
  const isTcp = app.speedtest.mode === 'tcp'
  app.speedtest = { ...app.speedtest, running: false, testing: [] }
  app.lastSpeedtest = { ...d, at: Date.now() }
  const skipNote = d.skipped > 0 ? `；${d.skipped} 个 UDP/自定义节点不适用 TCPing，已跳过` : ''
  if (d.cancelled) {
    notify(`测速已停止（已完成 ${d.ok + d.failed + d.skipped} / ${d.total} 个节点）`, 'info')
  } else if (d.ok === 0 && d.failed === 0 && d.skipped > 0) {
    notify('所选节点都是 UDP 类协议(如 Hysteria2)或自定义 JSON，TCPing 不适用，请改用「真延迟测速」', 'err', 7000)
  } else if (d.ok === 0) {
    notify(`测速完成：${d.failed} 个节点全部失败。点击「失败」可查看原因${skipNote}`, 'err', 7000)
  } else if (isTcp) {
    // TCPing 只代表端口可达：不点名「最快节点」，以免把端口通但密码/证书不对的节点当成推荐
    notify(
      `TCPing 完成：${d.ok} / ${d.total - d.skipped} 个节点端口可达（不代表能正常代理，请用「真延迟测速」确认）${skipNote}`,
      'ok',
      8000,
    )
  } else {
    const fast = nodeNameOf(d.fastest_id)
    const effective = d.total - d.skipped
    const head =
      effective === 1 && fast
        ? `测速完成：「${fast}」延迟 ${d.fastest_ms} ms`
        : `测速完成：${d.ok} / ${effective} 个节点可用${fast ? `，最快「${fast}」${d.fastest_ms} ms` : ''}`
    notify(`${head}${skipNote}`, 'ok', 7000)
  }
  void refreshState()
}

// ───────────────────────── 登录 / 退出 ─────────────────────────
async function enterSession() {
  await Promise.all([loadState(), loadLogs()])
  connectSse()
  startPolling()
}

function leaveSession() {
  disconnectSse()
  stopPolling()
  auth.authenticated = false
  app.config = null
}

onUnauthorized(() => {
  if (!auth.authenticated) return
  leaveSession()
  notify('登录已过期，请重新登录', 'err')
})

export async function checkAuth() {
  auth.checking = true
  auth.error = ''
  try {
    const st = await api<{ setup_required: boolean; authenticated: boolean }>('/api/auth/status')
    auth.setupRequired = st.setup_required
    auth.authenticated = st.authenticated
    if (st.authenticated) await enterSession()
  } catch (e) {
    auth.error = errMsg(e)
  } finally {
    auth.checking = false
  }
}

/** 登录 / 首次设置密码。失败时抛出 ApiError(429 时带 retryAfter)，由登录页展示 */
export async function submitAuth(password: string) {
  const endpoint = auth.setupRequired ? '/api/auth/setup' : '/api/auth/login'
  await api(endpoint, { method: 'POST', json: { password } })
  auth.setupRequired = false
  auth.authenticated = true
  await enterSession()
}

export async function logout() {
  await api('/api/auth/logout', { method: 'POST' }).catch(() => {})
  leaveSession()
}

export async function changePassword(oldPassword: string, newPassword: string) {
  await api('/api/auth/password', {
    method: 'POST',
    json: { old_password: oldPassword, new_password: newPassword },
  })
}

// ───────────────────────── 核心与设置 ─────────────────────────
export async function toggleProxy() {
  if (!app.config || app.busy) return
  const next = !app.config.proxy_enabled
  if (next && !activeNode.value) {
    // 没有任何节点时后端只会返回一句「尚未选择活动节点」，这里直接告诉用户下一步该做什么
    notify('还没有可用的节点：请先在「节点」页导入或添加节点，再开启代理', 'err', 7000)
    return
  }
  app.busy = 'toggle'
  try {
    const res = await api<{ ok: boolean; running: boolean }>('/api/core/toggle', {
      method: 'POST',
      json: { enabled: next },
    })
    app.config.proxy_enabled = next
    app.running = res.running
    app.circuitOpen = false
    notify(next ? '透明代理已启动' : '透明代理已关闭，已恢复全屋直连')
    void refreshState()
  } catch (e) {
    notify(errMsg(e), 'err')
    void refreshState()
  } finally {
    app.busy = ''
  }
}

export async function restartCore() {
  if (app.busy) return
  app.busy = 'restart'
  try {
    await api('/api/core/restart', { method: 'POST' })
    notify('Xray 核心与防火墙规则已重载')
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    app.busy = ''
    void refreshState()
  }
}

export const DEFAULT_SPEEDTEST_URL = 'https://www.google.com/generate_204'

/** 保存设置：用当前配置补全未修改的字段(后端要求完整提交)，成功后以服务端回读的值为准 */
export async function saveSettings(patch: Partial<AppConfig>): Promise<void> {
  const base = app.config
  if (!base) throw new Error('配置尚未加载')
  const c = { ...base, ...patch }
  let url = (c.speedtest_url || '').trim()
  if (!/^https?:\/\//i.test(url)) url = DEFAULT_SPEEDTEST_URL
  await api('/api/settings', {
    method: 'PUT',
    json: {
      routing_mode: c.routing_mode,
      tproxy_enabled: c.tproxy_enabled,
      block_quic_foreign: c.block_quic_foreign,
      block_ipv6_leak: c.block_ipv6_leak,
      disable_ech: c.disable_ech,
      bt_direct: c.bt_direct,
      sub_fetch_mode: c.sub_fetch_mode,
      sub_user_agent: c.sub_user_agent,
      speedtest_url: url,
      speedtest_concurrency: clampInt(c.speedtest_concurrency, 1, 32, 6),
      speedtest_timeout_secs: clampInt(c.speedtest_timeout_secs, 3, 30, 8),
      tproxy_port: c.tproxy_port,
      mixed_port: c.mixed_port,
      mixed_allow_lan: !!c.mixed_allow_lan,
      dns_port: c.dns_port,
    },
  })
  await refreshState()
}

export async function setRoutingMode(mode: RoutingMode) {
  const c = app.config
  if (!c || c.routing_mode === mode) return
  const prev = c.routing_mode
  c.routing_mode = mode
  try {
    await saveSettings({ routing_mode: mode })
    notify(`路由模式已切换为「${routingLabel(mode)}」`)
  } catch (e) {
    c.routing_mode = prev
    notify(errMsg(e), 'err')
  }
}

export interface UploadResult {
  uploaded: string[]
  xray_version: string
  /** 上传了新的 xray 但代理正在运行：需要重载才会用上新核心 */
  needs_restart: boolean
}

export async function uploadCoreFiles(files: { file: File; as: 'xray' | 'geoip.dat' | 'geosite.dat' }[]) {
  const fd = new FormData()
  // 文件名由槽位决定，用户选的文件叫什么都无所谓(后端只认这三个名字)
  for (const f of files) fd.append('file', f.file, f.as)
  const res = await api<UploadResult>('/api/core/upload', { method: 'POST', body: fd })
  await refreshState()
  return res
}

export async function clearLogs() {
  try {
    await api('/api/logs', { method: 'DELETE' })
    app.logs = []
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}
