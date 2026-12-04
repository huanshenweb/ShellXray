import { computed, nextTick, reactive, ref, watch } from 'vue'
import { api, errMsg } from '../lib/api'
import { copyToClipboard } from '../lib/clipboard'
import { app, loadState, nodeNameOf, refreshState } from './app'
import {
  askConfirm,
  closeContextMenu,
  go,
  importDialog,
  notify,
  openContextMenu,
  subPrefill,
} from './ui'
import type { CertInfo, MenuItem, ProxyNode, SkippedItem, SpeedtestMode } from '../types'

// ───────────────────────── 列表：分组 / 搜索 / 排序 ─────────────────────────
export type SortField = 'default' | 'delay' | 'name' | 'protocol'

/** 'all' | 'manual' | 订阅 ID */
export const groupTab = ref<string>('all')
export const searchQuery = ref('')
export const sortField = ref<SortField>('default')
export const sortAsc = ref(true)

export const testingSet = computed(() => new Set(app.speedtest.testing))

export const filteredNodes = computed<ProxyNode[]>(() => {
  const c = app.config
  if (!c) return []
  const q = searchQuery.value.trim().toLowerCase()
  const list = c.nodes.filter((n) => {
    if (groupTab.value === 'manual' && n.sub_id) return false
    if (groupTab.value !== 'all' && groupTab.value !== 'manual' && n.sub_id !== groupTab.value) return false
    if (!q) return true
    return (
      n.name.toLowerCase().includes(q) ||
      n.address.toLowerCase().includes(q) ||
      n.protocol.toLowerCase().includes(q) ||
      n.security.toLowerCase().includes(q) ||
      n.network.toLowerCase().includes(q)
    )
  })
  if (sortField.value !== 'default') {
    list.sort((a, b) => {
      let cmp = 0
      if (sortField.value === 'delay') {
        // 没测过的排在失败的前面，失败的排最后
        const na = delayRank(a.id)
        const nb = delayRank(b.id)
        cmp = na - nb
      } else if (sortField.value === 'name') {
        cmp = a.name.localeCompare(b.name, 'zh-Hans-CN')
      } else if (sortField.value === 'protocol') {
        cmp = a.protocol.localeCompare(b.protocol)
      }
      return sortAsc.value ? cmp : -cmp
    })
  }
  return list
})

function delayRank(id: string): number {
  const d = app.delays[id]
  if (d === undefined) return 999_999
  if (d <= 0) return 999_998
  return d
}

export function toggleSort(field: Exclude<SortField, 'default'>) {
  if (sortField.value === field) {
    sortAsc.value = !sortAsc.value
  } else {
    sortField.value = field
    sortAsc.value = true
  }
}

export const failedNodeIds = computed(() =>
  (app.config?.nodes || []).filter((n) => (app.delays[n.id] ?? 0) < 0).map((n) => n.id),
)

// ───────────────────────── 测速结果的展示辅助 ─────────────────────────
export function delayText(id: string): string {
  if (testingSet.value.has(id)) return '测试中…'
  const d = app.delays[id]
  if (d === undefined) return '—'
  if (d < 0) return '失败'
  return `${d} ms`
}

export type DelayKind = 'idle' | 'testing' | 'ok' | 'warn' | 'slow' | 'bad'
export function delayKind(id: string): DelayKind {
  if (testingSet.value.has(id)) return 'testing'
  const d = app.delays[id]
  if (d === undefined) return 'idle'
  if (d < 0) return 'bad'
  if (d < 150) return 'ok'
  if (d < 380) return 'warn'
  return 'slow'
}

/** 该结果是否来自 TCPing(仅代表端口可达)：会打上「TCP」小标，避免误以为节点真的可用 */
export function isTcpResult(id: string): boolean {
  return app.delayModes[id] === 'tcp' && (app.delays[id] ?? 0) > 0 && !testingSet.value.has(id)
}

/** 悬停 / 详情里的说明：失败节点给出具体原因；TCPing 结果说明它的局限 */
export function delayTip(id: string): string {
  const d = app.delays[id]
  if (d === undefined) return ''
  if (d < 0) return app.delayErrors[id] || '测速失败(未记录原因，请重新测速)'
  if (isTcpResult(id)) {
    return 'TCPing 只测到服务器端口的 TCP 握手时间：说明端口可达，但不代表节点能正常代理(密码 / 证书 / 协议错误都测不出来)。请用「真延迟测速」确认可用性'
  }
  return ''
}

// ───────────────────────── 选择 / 键盘 ─────────────────────────
export const selectedIds = ref<Set<string>>(new Set())
/** Shift 范围选择的起点 / 键盘上下移动的当前行 */
export const anchorId = ref<string | null>(null)
export const focusId = ref<string | null>(null)

export function orderedSelectedIds(): string[] {
  return filteredNodes.value.filter((n) => selectedIds.value.has(n.id)).map((n) => n.id)
}

export const allVisibleSelected = computed(
  () => filteredNodes.value.length > 0 && filteredNodes.value.every((n) => selectedIds.value.has(n.id)),
)

export function selectAllVisible() {
  selectedIds.value = new Set(filteredNodes.value.map((n) => n.id))
}

export function clearSelection() {
  selectedIds.value = new Set()
  anchorId.value = null
}

export function toggleSelectAll() {
  if (allVisibleSelected.value) clearSelection()
  else selectAllVisible()
}

export function toggleRowSelect(id: string) {
  const s = new Set(selectedIds.value)
  if (s.has(id)) s.delete(id)
  else s.add(id)
  selectedIds.value = s
}

/** 行点击：普通点击单选；Ctrl/⌘ 点击切换；Shift 点击选中范围 */
export function onRowClick(e: MouseEvent, node: ProxyNode) {
  closeContextMenu()
  const id = node.id
  focusId.value = id
  if (e.ctrlKey || e.metaKey) {
    toggleRowSelect(id)
    anchorId.value = id
  } else if (e.shiftKey && anchorId.value) {
    const list = filteredNodes.value
    const a = list.findIndex((n) => n.id === anchorId.value)
    const b = list.findIndex((n) => n.id === id)
    if (a >= 0 && b >= 0) {
      const [lo, hi] = a < b ? [a, b] : [b, a]
      selectedIds.value = new Set(list.slice(lo, hi + 1).map((n) => n.id))
    } else {
      selectedIds.value = new Set([id])
      anchorId.value = id
    }
  } else {
    selectedIds.value = new Set([id])
    anchorId.value = id
  }
}

export function onRowCheckbox(node: ProxyNode) {
  toggleRowSelect(node.id)
  anchorId.value = node.id
  focusId.value = node.id
}

/** ↑/↓ 移动当前行；Shift 同时扩展选择范围 */
export function moveSelection(delta: number, extend: boolean) {
  const list = filteredNodes.value
  if (!list.length) return
  let idx = focusId.value ? list.findIndex((n) => n.id === focusId.value) : -1
  if (idx < 0) idx = delta > 0 ? -1 : list.length
  const next = Math.max(0, Math.min(list.length - 1, idx + delta))
  const id = list[next].id
  focusId.value = id
  const a = anchorId.value ? list.findIndex((n) => n.id === anchorId.value) : -1
  if (extend && a >= 0) {
    const [lo, hi] = a < next ? [a, next] : [next, a]
    selectedIds.value = new Set(list.slice(lo, hi + 1).map((n) => n.id))
  } else {
    selectedIds.value = new Set([id])
    anchorId.value = id
  }
  nextTick(() => document.querySelector(`[data-node-id="${id}"]`)?.scrollIntoView({ block: 'nearest' }))
}

export function activateSelected() {
  const ids = orderedSelectedIds()
  if (!ids.length) return
  void selectNode(focusId.value && selectedIds.value.has(focusId.value) ? focusId.value : ids[0])
}

/** 当前「详情面板」展示的节点：优先焦点行，其次唯一选中项 */
export const detailNode = computed<ProxyNode | null>(() => {
  const c = app.config
  if (!c) return null
  const ids = orderedSelectedIds()
  if (ids.length === 0) return null
  const id = focusId.value && selectedIds.value.has(focusId.value) ? focusId.value : ids[0]
  return c.nodes.find((n) => n.id === id) ?? null
})

// 节点被删除 / 被订阅下架 / 切换分组或搜索后：清理已经看不见的选择状态
// (否则按 Delete 会误删屏幕上根本看不到的节点)
watch(
  () => app.config?.nodes,
  (nodes) => {
    if (!nodes) return
    const alive = new Set(nodes.map((n) => n.id))
    if ([...selectedIds.value].some((id) => !alive.has(id))) {
      selectedIds.value = new Set([...selectedIds.value].filter((id) => alive.has(id)))
    }
    if (anchorId.value && !alive.has(anchorId.value)) anchorId.value = null
    if (focusId.value && !alive.has(focusId.value)) focusId.value = null
  },
)
watch(
  () => app.config?.subscriptions,
  (subs) => {
    if (!subs) return
    if (groupTab.value !== 'all' && groupTab.value !== 'manual' && !subs.some((s) => s.id === groupTab.value)) {
      groupTab.value = 'all'
    }
  },
)
watch([groupTab, searchQuery], () => {
  const visible = new Set(filteredNodes.value.map((n) => n.id))
  const kept = [...selectedIds.value].filter((id) => visible.has(id))
  if (kept.length !== selectedIds.value.size) selectedIds.value = new Set(kept)
  if (focusId.value && !visible.has(focusId.value)) focusId.value = null
  if (anchorId.value && !visible.has(anchorId.value)) anchorId.value = null
})
// 整批测速结束后默认按延迟排序(用户手动选过排序方式则不去动它)
watch(
  () => app.lastSpeedtest,
  (d) => {
    if (d && !d.cancelled && d.total >= 2 && sortField.value === 'default') {
      sortField.value = 'delay'
      sortAsc.value = true
    }
  },
)

// ───────────────────────── 节点操作 ─────────────────────────
export async function selectNode(id: string) {
  const c = app.config
  if (!c) return
  app.busy = 'select'
  try {
    await api('/api/nodes/select', { method: 'POST', json: { id } })
    c.active_node_id = id
    notify(`活动节点已切换至「${nodeNameOf(id) || id}」`)
    void refreshState()
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    app.busy = ''
  }
}

/** 复制所选节点的分享链接(多个节点逐行)。链接含明文凭据，只在用户主动操作时才取 */
export async function copyShareLinks(ids: string[]) {
  if (!ids.length) return
  try {
    const res = await api<{ links: { link: string }[] }>('/api/nodes/share-links', {
      method: 'POST',
      json: { ids },
    })
    const ok = await copyToClipboard(res.links.map((l) => l.link).join('\n'))
    if (ok) notify(ids.length > 1 ? `已复制 ${ids.length} 个节点的分享链接` : '已复制分享链接')
    else notify('复制失败，请改用「查看 Outbound JSON」手动复制', 'err')
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}

/** 删除节点前先确认(列出名称；提醒活动节点会被自动切换) */
export async function requestDeleteNodes(ids: string[]) {
  const c = app.config
  if (!c) return
  const nodes = c.nodes.filter((n) => ids.includes(n.id))
  if (!nodes.length) return
  const hasActive = nodes.some((n) => n.id === c.active_node_id)
  const names =
    nodes
      .slice(0, 6)
      .map((n) => `· ${n.name}`)
      .join('\n') + (nodes.length > 6 ? `\n… 等共 ${nodes.length} 个` : '')
  let warn = ''
  if (hasActive) {
    warn = c.proxy_enabled
      ? '\n\n⚠ 其中包含当前正在使用的活动节点：删除后会自动切换到列表中的第一个节点并重载代理。'
      : '\n\n其中包含当前活动节点：删除后会自动切换到列表中的第一个节点。'
  }
  const ok = await askConfirm({
    title: `删除 ${nodes.length} 个节点？`,
    message: names + warn,
    okText: '删除',
    danger: true,
  })
  if (ok) await deleteNodes(nodes.map((n) => n.id))
}

async function deleteNodes(ids: string[]) {
  if (!ids.length) return
  const wasProxy = !!app.config?.proxy_enabled
  const prevActive = app.config?.active_node_id || null
  try {
    const res = await api<{ deleted: number; proxy_enabled?: boolean }>('/api/nodes/batch-delete', {
      method: 'POST',
      json: { ids },
    })
    await loadState()
    const nowActive = app.config?.active_node_id || null
    const nowActiveName = nodeNameOf(nowActive)
    if (wasProxy && res.proxy_enabled === false) {
      // 删到没有可用节点：后端已按「故障安全」回退直连，务必让用户知道
      notify(`已删除 ${res.deleted} 个节点；已无可用节点，透明代理已自动关闭（全屋直连）`, 'err', 7000)
    } else if (prevActive && prevActive !== nowActive && nowActiveName) {
      notify(
        `已删除 ${res.deleted} 个节点；活动节点已自动切换为「${nowActiveName}」${wasProxy ? '，代理已重载' : ''}`,
        'ok',
        6000,
      )
    } else {
      notify(`已删除 ${res.deleted} 个节点`)
    }
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}

// ───────────────────────── 测速 ─────────────────────────
/** 未显式指定时：有选中节点测选中的，否则测当前列表(分组 / 搜索过滤后)里的全部节点 */
export function speedtestTargets(): string[] {
  return selectedIds.value.size > 0 ? orderedSelectedIds() : filteredNodes.value.map((n) => n.id)
}

export async function runSpeedtest(ids?: string[], mode: SpeedtestMode = 'real') {
  if (app.speedtest.running) {
    notify('已有测速任务正在进行，请等待完成或点击「停止」', 'err')
    return
  }
  const targets = ids && ids.length ? ids : speedtestTargets()
  if (!targets.length) {
    notify('当前列表里没有可测速的节点', 'err')
    return
  }
  try {
    await api('/api/nodes/speedtest', { method: 'POST', json: { ids: targets, mode } })
    // 进度由 SSE 实时推送；这里以服务端状态为准同步一次，避免事件到达顺序带来的竞态
    await refreshState()
  } catch (e) {
    notify(errMsg(e), 'err')
    void refreshState()
  }
}

export async function stopSpeedtest() {
  try {
    await api('/api/nodes/speedtest/cancel', { method: 'POST' })
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}

/** 一键清除测速失败的节点(对应 v2rayN「移除无效节点」)，会先弹确认框 */
export function clearFailedNodes() {
  if (failedNodeIds.value.length) void requestDeleteNodes(failedNodeIds.value)
}

// ───────────────────────── 导入 ─────────────────────────
export const importReport = ref<{
  added: number
  dup: number
  skipped: SkippedItem[]
  warnings: string[]
} | null>(null)
export const importBusy = ref(false)

/** 单行 http(s) 链接基本就是订阅地址(节点分享链接都是 vless:// 之类的协议头) */
function isSubscriptionUrl(text: string): boolean {
  return /^https?:\/\/\S+$/i.test(text.trim())
}

export function openImportDialog(prefill = '') {
  importReport.value = null
  importDialog.text = prefill
  importDialog.open = true
}

/** 粘贴入口：订阅链接 → 跳到订阅页并预填；其余当作节点文本导入 */
export async function handlePastedText(raw: string) {
  const t = raw.trim()
  if (!t) return
  if (isSubscriptionUrl(t)) {
    importDialog.open = false
    subPrefill.value = t
    go('subs')
    notify('检测到订阅链接，已为你填好，确认后点击「添加并拉取」', 'info')
    return
  }
  await doImportText(t)
}

async function doImportText(raw: string) {
  importBusy.value = true
  try {
    const res = await api<{
      added_count: number
      duplicate_count: number
      skipped?: SkippedItem[]
      warnings?: string[]
    }>('/api/nodes/import', { method: 'POST', json: { content: raw } })
    const warnings = res.warnings || []
    const skipped = res.skipped || []
    importReport.value = { added: res.added_count, dup: res.duplicate_count, skipped, warnings }
    await loadState()
    if (skipped.length > 0 || warnings.length > 0) {
      // 有被跳过的行或需要提醒的内容：保持弹窗打开，把明细展示给用户
      importDialog.open = true
      notify(
        `导入新增 ${res.added_count} 条${skipped.length ? `，跳过 ${skipped.length} 条` : ''}${warnings.length ? `，${warnings.length} 条提示` : ''}（请查看明细）`,
        'ok',
        7000,
      )
    } else {
      importDialog.open = false
      notify(`成功导入 ${res.added_count} 个节点${res.duplicate_count ? `（去重 ${res.duplicate_count} 条）` : ''}`)
    }
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    importBusy.value = false
  }
}

/** 顶栏「导入」按钮：能直接读剪贴板就读，读不到(非安全上下文 / 无权限)就打开粘贴框 */
export async function triggerClipboardImport() {
  importReport.value = null
  if (navigator.clipboard && window.isSecureContext) {
    try {
      const text = (await navigator.clipboard.readText()).trim()
      if (text) {
        await handlePastedText(text)
        return
      }
    } catch {
      /* 没权限就走粘贴框 */
    }
  }
  openImportDialog()
}

// ───────────────────────── 节点编辑器 / 预览 ─────────────────────────
export const editor = reactive({ open: false, node: null as ProxyNode | null })

export function openAddNode() {
  editor.node = null
  editor.open = true
}
export function openEditNode(node: ProxyNode) {
  editor.node = node
  editor.open = true
}

export async function saveNode(node: ProxyNode): Promise<boolean> {
  try {
    if (node.id) {
      await api(`/api/nodes/${node.id}`, { method: 'PUT', json: node })
      // 只有「正在使用的活动节点」会立刻重载并经过 Xray 预检；其它节点只是保存，启用时才会生效
      const live = !!app.config?.proxy_enabled && app.config.active_node_id === node.id
      notify(live ? '节点已更新，代理已重载并通过 Xray 配置预检' : '节点已更新')
    } else {
      await api('/api/nodes', { method: 'POST', json: node })
      notify('节点添加成功')
    }
    editor.open = false
    await loadState()
    return true
  } catch (e) {
    notify(errMsg(e), 'err')
    return false
  }
}

/** 向服务器抓取 TLS/QUIC 证书指纹(支持 TCP TLS 及 Hysteria2 QUIC+Salamander) */
export function fetchCertFingerprint(
  address: string,
  port: number,
  sni: string,
  protocol = '',
  obfs = '',
  obfs_password = '',
): Promise<CertInfo> {
  return api<CertInfo>('/api/tools/fetch-cert', {
    method: 'POST',
    json: { address, port, sni, protocol, obfs, obfs_password },
  })
}

export const preview = reactive({
  open: false,
  id: '',
  json: '',
  link: '',
  revealed: false,
})

export async function openPreview(id: string, reveal = false) {
  try {
    const res = await api<{ outbound: unknown; share_link?: string }>(
      `/api/nodes/${id}/preview?reveal=${reveal}`,
    )
    preview.id = id
    preview.revealed = reveal
    preview.json = JSON.stringify(res.outbound, null, 2)
    preview.link = res.share_link || ''
    preview.open = true
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}

// ───────────────────────── 右键菜单 ─────────────────────────
function menuItems(): MenuItem[] {
  const n = selectedIds.value.size
  const single = n === 1
  const busy = app.speedtest.running
  const suffix = n > 1 ? `（${n} 个）` : ''
  return [
    { key: 'activate', label: '启用此节点', hint: 'Enter / 双击', icon: 'play', disabled: !single },
    { key: 'sep1', label: '', separator: true },
    { key: 'speed-real', label: `真延迟测速${suffix}`, icon: 'zap', disabled: busy },
    { key: 'speed-tcp', label: `TCPing 测试${suffix}`, icon: 'activity', disabled: busy },
    { key: 'sep2', label: '', separator: true },
    { key: 'copy', label: n > 1 ? `复制 ${n} 个分享链接` : '复制分享链接', hint: 'Ctrl+C', icon: 'copy' },
    { key: 'edit', label: '编辑…', icon: 'pencil', disabled: !single },
    { key: 'json', label: '查看 Outbound JSON…', icon: 'braces', disabled: !single },
    { key: 'sep3', label: '', separator: true },
    { key: 'select-all', label: '全选', hint: 'Ctrl+A', icon: 'check' },
    { key: 'delete', label: n > 1 ? `删除 ${n} 个节点…` : '删除节点…', hint: 'Del', icon: 'trash', danger: true },
  ]
}

function onMenuSelect(key: string) {
  closeContextMenu()
  const ids = orderedSelectedIds()
  switch (key) {
    case 'activate':
      activateSelected()
      break
    case 'speed-real':
      void runSpeedtest(ids, 'real')
      break
    case 'speed-tcp':
      void runSpeedtest(ids, 'tcp')
      break
    case 'copy':
      void copyShareLinks(ids)
      break
    case 'edit': {
      const n = app.config?.nodes.find((x) => x.id === ids[0])
      if (n) openEditNode(n)
      break
    }
    case 'json':
      if (ids[0]) void openPreview(ids[0], false)
      break
    case 'select-all':
      selectAllVisible()
      break
    case 'delete':
      void requestDeleteNodes(ids)
      break
  }
}

export function onRowContext(e: MouseEvent, node: ProxyNode) {
  // 在未选中的行上右键：先单选该行(与资源管理器、v2rayN 一致)
  if (!selectedIds.value.has(node.id)) {
    selectedIds.value = new Set([node.id])
    anchorId.value = node.id
  }
  focusId.value = node.id
  openContextMenu(e.clientX, e.clientY, menuItems(), onMenuSelect)
}

// ───────────────────────── 节点页键盘快捷键 ─────────────────────────
/** 返回 true 表示已处理(调用方应 preventDefault)。调用方负责保证：当前在节点页、没有弹窗、焦点不在输入框 */
export function handleNodesKey(e: KeyboardEvent): boolean {
  const ctrl = e.ctrlKey || e.metaKey
  const key = e.key.toLowerCase()
  if (ctrl && key === 'a') {
    selectAllVisible()
    return true
  }
  if (ctrl && key === 'c') {
    // 用户在页面里选中了文字时，保持浏览器默认的复制行为
    if ((window.getSelection()?.toString() || '') !== '') return false
    if (selectedIds.value.size > 0) {
      void copyShareLinks(orderedSelectedIds())
      return true
    }
    return false
  }
  if (e.key === 'Delete' && selectedIds.value.size > 0) {
    void requestDeleteNodes(orderedSelectedIds())
    return true
  }
  if (e.key === 'Enter' && selectedIds.value.size > 0) {
    activateSelected()
    return true
  }
  if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !ctrl) {
    moveSelection(e.key === 'ArrowDown' ? 1 : -1, e.shiftKey)
    return true
  }
  return false
}
