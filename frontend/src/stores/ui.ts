import { computed, reactive, ref, watch } from 'vue'
import type { MenuItem } from '../types'

// ───────────────────────── 页面路由(hash，不引入 vue-router 以省体积) ─────────────────────────
export type PageKey = 'dashboard' | 'nodes' | 'subs' | 'devices' | 'logs' | 'settings'

export const PAGES: { key: PageKey; label: string; desc: string; icon: string }[] = [
  { key: 'dashboard', label: '概览', desc: '运行状态与实时流量', icon: 'dashboard' },
  { key: 'nodes', label: '节点', desc: '导入、测速、切换节点', icon: 'globe' },
  { key: 'subs', label: '订阅', desc: '订阅源与自动同步', icon: 'rss' },
  { key: 'devices', label: '设备分流', desc: '按设备指定直连或节点', icon: 'monitor' },
  { key: 'logs', label: '日志', desc: 'Xray 与防火墙实时日志', icon: 'terminal' },
  { key: 'settings', label: '设置', desc: '护栏、端口、核心与安全', icon: 'sliders' },
]

function pageFromHash(): PageKey {
  const h = location.hash.replace(/^#\/?/, '')
  return PAGES.find((p) => p.key === h)?.key ?? 'dashboard'
}

export const page = ref<PageKey>(pageFromHash())

export function go(p: PageKey) {
  page.value = p
  if (location.hash !== `#/${p}`) history.replaceState(null, '', `#/${p}`)
}

window.addEventListener('hashchange', () => {
  page.value = pageFromHash()
})

// ───────────────────────── 界面偏好(本机浏览器保存) ─────────────────────────
export type ThemePref = 'auto' | 'dark' | 'light'
export type Density = 'comfortable' | 'compact'

const PREF_KEY = 'shellxray.prefs.v1'

export const prefs = reactive({
  theme: 'auto' as ThemePref,
  /** 在「随视口自动放大」的基础上再乘以这个系数 */
  scale: 1,
  density: 'comfortable' as Density,
})

try {
  const saved = JSON.parse(localStorage.getItem(PREF_KEY) || '{}')
  if (['auto', 'dark', 'light'].includes(saved.theme)) prefs.theme = saved.theme
  if (typeof saved.scale === 'number' && saved.scale >= 0.7 && saved.scale <= 2) prefs.scale = saved.scale
  if (['comfortable', 'compact'].includes(saved.density)) prefs.density = saved.density
} catch {
  /* 无痕模式等场景读不到 localStorage，用默认值 */
}

watch(
  prefs,
  () => {
    const root = document.documentElement
    if (prefs.theme === 'auto') root.removeAttribute('data-theme')
    else root.setAttribute('data-theme', prefs.theme)
    root.style.setProperty('--ui-scale', String(prefs.scale))
    try {
      localStorage.setItem(PREF_KEY, JSON.stringify(prefs))
    } catch {
      /* ignore */
    }
  },
  { deep: true, immediate: true },
)

// ───────────────────────── Toast ─────────────────────────
export interface Toast {
  id: number
  type: 'ok' | 'err' | 'info'
  msg: string
}

let seq = 0
export const toasts = ref<Toast[]>([])

export function dismissToast(id: number) {
  toasts.value = toasts.value.filter((t) => t.id !== id)
}

export function notify(msg: string, type: Toast['type'] = 'ok', ms = 4200) {
  // 同一条提示还在屏幕上时不重复弹(例如登录过期时回调和请求报错会各发一次)
  if (toasts.value.some((t) => t.msg === msg && t.type === type)) return
  const id = ++seq
  toasts.value = [...toasts.value.slice(-4), { id, type, msg }]
  // 错误提示至少停留 6 秒，给用户读完的时间
  setTimeout(() => dismissToast(id), type === 'err' ? Math.max(ms, 6000) : ms)
}

// ───────────────────────── 确认框(Promise 风格) ─────────────────────────
export const confirmState = reactive({
  open: false,
  title: '',
  message: '',
  okText: '确定',
  danger: false,
})
let confirmResolver: ((v: boolean) => void) | null = null

export function askConfirm(opts: {
  title: string
  message: string
  okText?: string
  danger?: boolean
}): Promise<boolean> {
  // 上一个确认框还没处理完就弹新的：视为取消旧的
  confirmResolver?.(false)
  confirmState.title = opts.title
  confirmState.message = opts.message
  confirmState.okText = opts.okText || '确定'
  confirmState.danger = !!opts.danger
  confirmState.open = true
  return new Promise<boolean>((resolve) => {
    confirmResolver = resolve
  })
}

export function resolveConfirm(v: boolean) {
  confirmState.open = false
  const r = confirmResolver
  confirmResolver = null
  r?.(v)
}

// ───────────────────────── 弹窗栈(Esc 关闭最上层；弹窗打开时屏蔽页面快捷键) ─────────────────────────
const modalStack = ref<{ id: number; close: () => void }[]>([])
export const anyModalOpen = computed(() => modalStack.value.length > 0 || confirmState.open)

export function registerModal(close: () => void): number {
  const id = ++seq
  modalStack.value = [...modalStack.value, { id, close }]
  return id
}
export function unregisterModal(id: number) {
  modalStack.value = modalStack.value.filter((m) => m.id !== id)
}
/** Esc：关闭最上层弹窗，返回是否真的关闭了某个弹窗 */
export function closeTopModal(): boolean {
  const top = modalStack.value[modalStack.value.length - 1]
  if (!top) return false
  top.close()
  return true
}

// ───────────────────────── 右键菜单 ─────────────────────────
export const ctx = reactive({
  open: false,
  x: 0,
  y: 0,
  items: [] as MenuItem[],
  onSelect: null as ((key: string) => void) | null,
})

export function openContextMenu(x: number, y: number, items: MenuItem[], onSelect: (key: string) => void) {
  ctx.x = x
  ctx.y = y
  ctx.items = items
  ctx.onSelect = onSelect
  ctx.open = true
}
export function closeContextMenu() {
  ctx.open = false
}

// ───────────────────────── 跨页面的小请求 ─────────────────────────
/** 导入对话框(顶栏按钮 / 节点页 / 全局粘贴都会打开它) */
export const importDialog = reactive({ open: false, text: '' })
/** 粘贴了订阅链接时，跳到订阅页并预填 */
export const subPrefill = ref('')
