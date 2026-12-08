<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../components/Icon.vue'
import NodeDetail from '../components/NodeDetail.vue'
import ProtoBadge from '../components/ProtoBadge.vue'
import { app, proxyState } from '../stores/app'
import {
  allVisibleSelected,
  clearFailedNodes,
  clearSelection,
  delayKind,
  delayText,
  delayTip,
  failedNodeIds,
  filteredNodes,
  focusId,
  groupTab,
  isTcpResult,
  onRowCheckbox,
  onRowClick,
  onRowContext,
  openAddNode,
  runSpeedtest,
  searchQuery,
  selectNode,
  selectedIds,
  sortAsc,
  sortField,
  stopSpeedtest,
  toggleSelectAll,
  toggleSort,
  triggerClipboardImport,
} from '../stores/nodes'
import { go, prefs } from '../stores/ui'

const cfg = computed(() => app.config)

const tabs = computed(() => {
  const c = cfg.value
  if (!c) return []
  const counts = new Map<string, number>()
  let manual = 0
  for (const n of c.nodes) {
    if (n.sub_id) counts.set(n.sub_id, (counts.get(n.sub_id) ?? 0) + 1)
    else manual++
  }
  const list = [{ id: 'all', label: '全部', count: c.nodes.length }]
  if (manual) list.push({ id: 'manual', label: '手动添加', count: manual })
  for (const s of c.subscriptions) list.push({ id: s.id, label: s.name || '订阅', count: counts.get(s.id) ?? 0 })
  return list
})

const partial = computed(() => selectedIds.value.size > 0 && !allVisibleSelected.value)
const total = computed(() => cfg.value?.nodes.length ?? 0)
const progress = computed(() =>
  app.speedtest.total ? Math.round((app.speedtest.done / app.speedtest.total) * 100) : 0,
)
const targetCount = computed(() => (selectedIds.value.size > 0 ? selectedIds.value.size : filteredNodes.value.length))
const targetLabel = computed(() => (selectedIds.value.size > 0 ? `所选 ${targetCount.value} 个` : `当前列表 ${targetCount.value} 个`))

const DELAY_CLASS: Record<string, string> = {
  idle: 'text-fg-subtle',
  testing: 'bg-accent/12 text-accent',
  ok: 'bg-ok/12 text-ok',
  warn: 'bg-warn/12 text-warn',
  slow: 'bg-orange-400/12 text-orange-400',
  bad: 'bg-bad/12 text-bad',
}

function isActive(id: string) {
  return id === cfg.value?.active_node_id
}
function stripe(id: string) {
  if (focusId.value === id && selectedIds.value.has(id)) return 'shadow-[inset_3px_0_0_var(--c-accent)]'
  if (isActive(id)) return 'shadow-[inset_3px_0_0_var(--c-ok)]'
  return ''
}
function transport(n: { protocol: string; network: string; security: string; ssv_mode?: string; alpn?: string }) {
  if (n.protocol === 'hysteria2') return 'quic · tls'
  if (n.protocol === 'ssveil') {
    const m = n.ssv_mode || 'shadow'
    const a = n.alpn || (m === 'web' ? 'h2,h3' : 'h2')
    return `${m} · ${a}`
  }
  return `${n.network || 'tcp'} · ${n.security || 'none'}`
}
function sortMark(f: string) {
  return sortField.value === f ? (sortAsc.value ? '↑' : '↓') : ''
}
function resetFilters() {
  groupTab.value = 'all'
  searchQuery.value = ''
}
</script>

<template>
  <div class="flex h-full min-h-0 gap-6 p-4 sm:p-6 xl:p-8">
    <section class="card flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
      <!-- 分组 + 搜索 -->
      <div class="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-line px-5 py-3.5">
        <div class="flex min-w-0 flex-1 items-center gap-1.5 overflow-x-auto pb-0.5" role="tablist">
          <button
            v-for="t in tabs"
            :key="t.id"
            type="button"
            role="tab"
            :aria-selected="groupTab === t.id"
            class="flex shrink-0 items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium whitespace-nowrap transition-colors"
            :class="groupTab === t.id ? 'bg-accent/12 text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'"
            @click="groupTab = t.id"
          >
            {{ t.label }}
            <span class="rounded-md bg-surface-3 px-1.5 font-mono text-[0.7rem] leading-5 tabular-nums">{{ t.count }}</span>
          </button>
        </div>
        <div class="relative w-full sm:w-64 xl:w-80">
          <Icon name="search" class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-fg-subtle" />
          <input
            id="node-search"
            v-model="searchQuery"
            type="search"
            class="input !pl-9"
            placeholder="搜索名称 / 地址 / 协议（按 / 聚焦）"
            @keydown.esc.stop="searchQuery = ''; ($event.target as HTMLInputElement).blur()"
          />
        </div>
      </div>

      <!-- 操作栏 -->
      <div class="flex flex-wrap items-center gap-2.5 border-b border-line bg-surface-2/60 px-5 py-3">
        <template v-if="app.speedtest.running">
          <div class="flex min-w-60 flex-1 items-center gap-3">
            <Icon name="loader" spin class="text-accent" />
            <div class="min-w-0 flex-1">
              <div class="flex items-center justify-between text-[0.78rem]">
                <span class="font-medium">{{ app.speedtest.mode === 'tcp' ? 'TCPing' : '真延迟测速' }}进行中</span>
                <span class="font-mono text-fg-muted tabular-nums">{{ app.speedtest.done }} / {{ app.speedtest.total }}</span>
              </div>
              <div class="mt-1.5 h-1.5 overflow-hidden rounded-full bg-surface-3">
                <div class="h-full rounded-full bg-accent transition-all duration-300" :style="{ width: progress + '%' }"></div>
              </div>
            </div>
          </div>
          <button type="button" class="btn btn-danger" @click="stopSpeedtest()"><Icon name="stop" /> 停止</button>
        </template>
        <template v-else>
          <button type="button" class="btn btn-primary" :disabled="!targetCount" @click="runSpeedtest(undefined, 'real')">
            <Icon name="zap" /> 真延迟测速<span class="hidden font-normal opacity-80 lg:inline">（{{ targetLabel }}）</span>
          </button>
          <button type="button" class="btn" :disabled="!targetCount" title="仅测 TCP 握手(端口可达性)，不代表可用" @click="runSpeedtest(undefined, 'tcp')">
            <Icon name="activity" /> TCPing
          </button>
          <button
            v-if="failedNodeIds.length"
            type="button"
            class="btn btn-danger"
            title="删除测速失败的节点"
            @click="clearFailedNodes()"
          >
            <Icon name="broom" /> 清除失败 ({{ failedNodeIds.length }})
          </button>
        </template>

        <div class="ml-auto flex flex-wrap items-center gap-2.5">
          <span class="hidden text-[0.8rem] text-fg-subtle md:inline">
            共 {{ filteredNodes.length }}<template v-if="filteredNodes.length !== total"> / {{ total }}</template> 个
            <template v-if="selectedIds.size">· 已选 {{ selectedIds.size }}</template>
          </span>
          <button
            v-if="selectedIds.size"
            type="button"
            class="btn btn-ghost btn-sm"
            @click="clearSelection()"
          >
            取消选择
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            :title="prefs.density === 'compact' ? '切换为宽松行距' : '切换为紧凑行距'"
            @click="prefs.density = prefs.density === 'compact' ? 'comfortable' : 'compact'"
          >
            <Icon name="menu" />
          </button>
          <button type="button" class="btn" @click="triggerClipboardImport()"><Icon name="clipboard" /> 导入</button>
          <button type="button" class="btn" @click="openAddNode()"><Icon name="plus" /> 添加节点</button>
        </div>
      </div>

      <!-- 列表 -->
      <div class="relative min-h-0 flex-1 overflow-auto">
        <!-- 完全没有节点 -->
        <div v-if="!total" class="flex h-full flex-col items-center justify-center gap-6 p-10 text-center">
          <div class="flex size-16 items-center justify-center rounded-2xl bg-accent/12 text-accent">
            <Icon name="globe" size="2em" />
          </div>
          <div>
            <h3 class="text-lg font-semibold">还没有节点</h3>
            <p class="mt-1.5 max-w-md text-sm leading-relaxed text-fg-muted">
              复制节点分享链接后在这里按 <span class="kbd">Ctrl</span> + <span class="kbd">V</span> 即可导入；也可以添加订阅，或手动填写。
            </p>
          </div>
          <div class="flex flex-wrap justify-center gap-3">
            <button type="button" class="btn btn-primary" @click="triggerClipboardImport()"><Icon name="clipboard" /> 从剪贴板导入</button>
            <button type="button" class="btn" @click="go('subs')"><Icon name="rss" /> 添加订阅</button>
            <button type="button" class="btn" @click="openAddNode()"><Icon name="plus" /> 手动添加</button>
          </div>
        </div>

        <!-- 过滤后为空 -->
        <div v-else-if="!filteredNodes.length" class="flex h-full flex-col items-center justify-center gap-4 p-10 text-center">
          <Icon name="search" size="2em" class="text-fg-subtle" />
          <p class="text-sm text-fg-muted">没有符合条件的节点</p>
          <button type="button" class="btn btn-sm" @click="resetFilters">清除筛选</button>
        </div>

        <table v-else class="tbl" :class="prefs.density === 'compact' ? 'tbl-compact' : 'tbl-comfortable'">
          <thead>
            <tr>
              <th class="w-12 pl-5">
                <input
                  type="checkbox"
                  class="size-4 align-middle"
                  :checked="allVisibleSelected"
                  :indeterminate="partial"
                  aria-label="全选"
                  @change="toggleSelectAll()"
                />
              </th>
              <th>
                <button type="button" class="inline-flex items-center gap-1 uppercase hover:text-fg" @click="toggleSort('name')">
                  名称 <span class="text-accent">{{ sortMark('name') }}</span>
                </button>
              </th>
              <th class="w-24">
                <button type="button" class="inline-flex items-center gap-1 uppercase hover:text-fg" @click="toggleSort('protocol')">
                  协议 <span class="text-accent">{{ sortMark('protocol') }}</span>
                </button>
              </th>
              <th class="hidden lg:table-cell">服务器</th>
              <th class="hidden xl:table-cell">传输 / 安全</th>
              <th class="w-36">
                <button type="button" class="inline-flex items-center gap-1 uppercase hover:text-fg" @click="toggleSort('delay')">
                  延迟 <span class="text-accent">{{ sortMark('delay') }}</span>
                </button>
              </th>
              <th class="w-36 pr-4"></th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="n in filteredNodes"
              :key="n.id"
              :data-node-id="n.id"
              class="cursor-default select-none"
              :class="selectedIds.has(n.id) ? 'bg-accent/10 hover:!bg-accent/15' : ''"
              @click="onRowClick($event, n)"
              @dblclick="selectNode(n.id)"
              @contextmenu.prevent="onRowContext($event, n)"
            >
              <td class="pl-5" :class="stripe(n.id)">
                <input
                  type="checkbox"
                  class="size-4 align-middle"
                  :checked="selectedIds.has(n.id)"
                  :aria-label="`选择 ${n.name}`"
                  @click.stop
                  @change="onRowCheckbox(n)"
                />
              </td>
              <td class="w-full max-w-0 min-w-[10rem]">
                <div class="flex items-center gap-2.5">
                  <span
                    v-if="isActive(n.id)"
                    class="dot bg-ok"
                    :class="proxyState === 'on' ? 'dot-live' : ''"
                    title="当前活动节点"
                  ></span>
                  <span class="truncate font-medium" :title="n.name">{{ n.name }}</span>
                  <span v-if="isActive(n.id)" class="badge shrink-0 bg-ok/15 text-ok">使用中</span>
                </div>
              </td>
              <td><ProtoBadge :protocol="n.protocol" /></td>
              <td class="hidden max-w-[16rem] truncate font-mono text-[0.8rem] text-fg-muted lg:table-cell" :title="`${n.address}:${n.port}`">
                {{ n.address }}:{{ n.port }}
              </td>
              <td class="hidden font-mono text-[0.78rem] whitespace-nowrap text-fg-subtle xl:table-cell">{{ transport(n) }}</td>
              <td class="whitespace-nowrap">
                <span
                  class="inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[0.78rem] font-semibold tabular-nums"
                  :class="DELAY_CLASS[delayKind(n.id)]"
                  :title="delayTip(n.id)"
                >
                  <Icon v-if="delayKind(n.id) === 'testing'" name="loader" spin size="0.9em" />
                  {{ delayText(n.id) }}
                  <span v-if="isTcpResult(n.id)" class="rounded bg-surface-3 px-1 text-[0.6rem] font-sans font-medium text-fg-muted">TCP</span>
                </span>
              </td>
              <td class="pr-4 text-right whitespace-nowrap">
                <button
                  v-if="!isActive(n.id)"
                  type="button"
                  class="btn btn-sm"
                  :disabled="!!app.busy"
                  @click.stop="selectNode(n.id)"
                >
                  启用
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-icon btn-sm ml-1"
                  aria-label="更多操作"
                  @click.stop="onRowContext($event, n)"
                >
                  <Icon name="more" />
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div
        class="hidden flex-wrap items-center gap-x-5 gap-y-1 border-t border-line bg-surface-2/60 px-5 py-2 text-[0.72rem] text-fg-subtle lg:flex"
      >
        <span><span class="kbd">单击</span> 选择 · <span class="kbd">双击</span> / <span class="kbd">Enter</span> 启用</span>
        <span><span class="kbd">Ctrl</span>/<span class="kbd">Shift</span> 多选</span>
        <span><span class="kbd">Ctrl</span>+<span class="kbd">A</span> 全选 · <span class="kbd">Ctrl</span>+<span class="kbd">C</span> 复制链接</span>
        <span><span class="kbd">Del</span> 删除 · <span class="kbd">↑</span><span class="kbd">↓</span> 移动 · <span class="kbd">右键</span> 菜单</span>
        <span><span class="kbd">Ctrl</span>+<span class="kbd">V</span> 导入</span>
      </div>
    </section>

    <aside class="hidden h-full w-[25rem] shrink-0 2xl:block">
      <NodeDetail />
    </aside>
  </div>
</template>
