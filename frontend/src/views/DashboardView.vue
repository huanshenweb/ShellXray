<script setup lang="ts">
import { computed } from 'vue'
import Icon from '../components/Icon.vue'
import ProtoBadge from '../components/ProtoBadge.vue'
import Sparkline from '../components/Sparkline.vue'
import {
  ROUTING_MODES,
  formatBytes,
  formatClock,
  formatRate,
  logTone,
  relativeTime,
} from '../lib/format'
import { activeNode, app, proxyState, restartCore, setRoutingMode, toggleProxy } from '../stores/app'
import {
  anchorId,
  focusId,
  groupTab,
  runSpeedtest,
  searchQuery,
  selectedIds,
  stopSpeedtest,
} from '../stores/nodes'
import { go } from '../stores/ui'
import type { RoutingMode } from '../types'

const cfg = computed(() => app.config)

const heroTitle = computed(() =>
  proxyState.value === 'on' ? '透明代理运行中' : proxyState.value === 'recovering' ? '正在自动恢复…' : '代理已关闭',
)
const heroSub = computed(() => {
  if (!cfg.value) return ''
  if (proxyState.value === 'on') return '局域网设备的流量正按所选路由模式分流；任何故障都会自动回退为直连。'
  if (proxyState.value === 'recovering')
    return 'Xray 核心没有在运行，面板正在自动拉起它（最多重试 3 次，仍失败会自动关闭代理并回到直连）。'
  if (app.circuitOpen) return '看门狗曾触发熔断并强制回退直连。排查日志后，点击电源按钮重新开启。'
  return '当前为全屋直连，不影响正常上网。选好节点后点击电源按钮即可开启。'
})
const powerClass = computed(() =>
  proxyState.value === 'on'
    ? 'border-ok text-ok bg-ok/10 shadow-[var(--glow-ok)]'
    : proxyState.value === 'recovering'
      ? 'border-warn text-warn bg-warn/10 animate-pulse'
      : 'border-line-strong text-fg-subtle bg-surface-2 hover:border-accent hover:text-accent',
)

const upSeries = computed(() => app.history.map((h) => h.up))
const downSeries = computed(() => app.history.map((h) => h.down))

const nodeCount = computed(() => cfg.value?.nodes.length ?? 0)

const stats = computed(() => {
  const nodes = cfg.value?.nodes ?? []
  const tested = nodes.filter((n) => app.delays[n.id] !== undefined)
  const ok = tested.filter((n) => (app.delays[n.id] ?? 0) > 0)
  let fastest: { name: string; ms: number } | null = null
  for (const n of ok) {
    const ms = app.delays[n.id]
    if (!fastest || ms < fastest.ms) fastest = { name: n.name, ms }
  }
  return { tested: tested.length, ok: ok.length, fastest }
})

const latestSub = computed(() => {
  const subs = cfg.value?.subscriptions ?? []
  const t = Math.max(0, ...subs.map((s) => s.last_updated))
  return t ? `最近更新 ${relativeTime(t)}` : subs.length ? '尚未成功更新' : '尚未添加订阅'
})

const tiles = computed(() => [
  {
    key: 'nodes',
    icon: 'globe',
    label: '节点',
    value: String(nodeCount.value),
    sub: stats.value.tested ? `已测速 ${stats.value.tested} · 可用 ${stats.value.ok}` : '尚未测速',
    to: 'nodes' as const,
    tone: 'text-accent bg-accent/12',
  },
  {
    key: 'fast',
    icon: 'zap',
    label: '最快节点',
    value: stats.value.fastest ? `${stats.value.fastest.ms} ms` : '—',
    sub: stats.value.fastest ? stats.value.fastest.name : '运行一次真延迟测速即可看到',
    to: 'nodes' as const,
    tone: 'text-ok bg-ok/12',
  },
  {
    key: 'subs',
    icon: 'rss',
    label: '订阅',
    value: String(cfg.value?.subscriptions.length ?? 0),
    sub: latestSub.value,
    to: 'subs' as const,
    tone: 'text-info bg-info/12',
  },
  {
    key: 'dev',
    icon: 'monitor',
    label: '设备分流策略',
    value: String(cfg.value?.device_policies.filter((d) => d.enabled).length ?? 0),
    sub: '按 MAC 指定直连或走某个节点',
    to: 'devices' as const,
    tone: 'text-violet bg-violet/12',
  },
])

interface Check {
  key: string
  label: string
  state: 'ok' | 'warn' | 'bad' | 'off'
  text: string
}
const checks = computed<Check[]>(() => {
  const c = cfg.value
  if (!c) return []
  const list: Check[] = []
  list.push(
    !c.proxy_enabled
      ? { key: 'core', label: 'Xray 核心', state: 'off', text: '代理未启用，核心不运行（全屋直连）' }
      : app.running
        ? { key: 'core', label: 'Xray 核心', state: 'ok', text: `运行中${app.xrayVersion ? ` · v${app.xrayVersion}` : ''}` }
        : { key: 'core', label: 'Xray 核心', state: 'bad', text: '未运行，正在自动恢复' },
  )
  list.push(
    app.circuitOpen
      ? { key: 'fuse', label: '故障安全', state: 'bad', text: '看门狗已熔断：已强制回退直连' }
      : { key: 'fuse', label: '故障安全', state: 'ok', text: '正常：崩溃 / 规则丢失会自动回到直连' },
  )
  list.push(
    app.hasGeo
      ? { key: 'geo', label: '分流数据库', state: 'ok', text: 'geoip.dat / geosite.dat 已就绪' }
      : {
          key: 'geo',
          label: '分流数据库',
          state: 'warn',
          text: '未检测到 geo 库：「绕过大陆」会退化为全局代理，「黑名单」会退化为全直连。请到「设置」上传',
        },
  )
  list.push(
    app.cn4Count > 0
      ? {
          key: 'cn4',
          label: '国内直通',
          state: 'ok',
          text: `已装载 ${app.cn4Count} 条国内网段：国内流量不进 Xray，保留硬件加速`,
        }
      : !c.proxy_enabled
        ? { key: 'cn4', label: '国内直通', state: 'off', text: '代理未启用：流量不经过 Xray，无需装载' }
        : c.routing_mode !== 'bypass_cn'
          ? { key: 'cn4', label: '国内直通', state: 'off', text: '当前路由模式不使用国内网段直通' }
          : {
              key: 'cn4',
              label: '国内直通',
              state: 'warn',
              text: '未装载国内网段：国内流量也会经过 Xray，CPU 占用更高且无法硬件加速',
            },
  )
  list.push(
    c.block_ipv6_leak
      ? { key: 'v6', label: 'IPv6 防泄漏', state: 'ok', text: '已开启' }
      : { key: 'v6', label: 'IPv6 防泄漏', state: 'warn', text: '已关闭：公网 IPv6 流量可能绕过代理' },
  )
  list.push(
    app.sse
      ? { key: 'sse', label: '实时连接', state: 'ok', text: '已连接（事件推送）' }
      : { key: 'sse', label: '实时连接', state: 'warn', text: '已断开，使用定时轮询兜底' },
  )
  return list
})
const CHECK_ICON = { ok: 'check', warn: 'alert', bad: 'alert', off: 'pause' } as const
const CHECK_TONE = { ok: 'text-ok bg-ok/12', warn: 'text-warn bg-warn/12', bad: 'text-bad bg-bad/12', off: 'text-fg-subtle bg-surface-3' } as const

const ranking = computed(() => {
  const nodes = cfg.value?.nodes ?? []
  return nodes
    .filter((n) => (app.delays[n.id] ?? 0) > 0)
    .map((n) => ({ node: n, ms: app.delays[n.id] }))
    .sort((a, b) => a.ms - b.ms)
    .slice(0, 7)
})

const recentLogs = computed(() => app.logs.slice(-9))

function goToNode(id: string) {
  groupTab.value = 'all'
  searchQuery.value = ''
  selectedIds.value = new Set([id])
  anchorId.value = id
  focusId.value = id
  go('nodes')
  setTimeout(() => document.querySelector(`[data-node-id="${id}"]`)?.scrollIntoView({ block: 'center' }), 60)
}

function speedtestAll(mode: 'real' | 'tcp') {
  const ids = (cfg.value?.nodes ?? []).map((n) => n.id)
  void runSpeedtest(ids, mode)
}
</script>

<template>
  <div class="h-full overflow-y-auto">
    <div v-if="!cfg" class="mx-auto grid max-w-[120rem] gap-6 p-6 xl:p-8">
      <div class="skeleton h-56"></div>
      <div class="skeleton h-72"></div>
    </div>

    <div v-else class="mx-auto grid max-w-[120rem] gap-6 p-4 sm:p-6 xl:grid-cols-12 xl:p-8">
      <!-- 总览：电源 + 状态 -->
      <section class="card relative overflow-hidden xl:col-span-5">
        <div
          class="pointer-events-none absolute inset-0 transition-opacity duration-700"
          :class="proxyState === 'on' ? 'opacity-100' : 'opacity-0'"
          style="background: radial-gradient(40rem 18rem at 12% 0%, color-mix(in oklab, var(--c-ok) 14%, transparent), transparent)"
        ></div>
        <div class="relative flex flex-col gap-6 p-6 sm:flex-row sm:items-center">
          <button
            type="button"
            class="relative flex size-28 shrink-0 items-center justify-center self-center rounded-full border-2 transition-all duration-300 disabled:opacity-70"
            :class="powerClass"
            :disabled="!!app.busy"
            :aria-label="proxyState === 'off' ? '开启透明代理' : '关闭透明代理'"
            @click="toggleProxy()"
          >
            <Icon v-if="app.busy === 'toggle'" name="loader" spin size="2.6rem" />
            <Icon v-else name="power" size="2.6rem" />
          </button>
          <div class="min-w-0 flex-1">
            <div class="text-[0.75rem] font-medium tracking-wider text-fg-subtle uppercase">透明代理</div>
            <h2 class="mt-1 text-[1.65rem] leading-tight font-semibold tracking-tight">{{ heroTitle }}</h2>
            <p class="mt-2 text-sm leading-relaxed text-fg-muted">{{ heroSub }}</p>
          </div>
        </div>

        <dl class="relative grid grid-cols-1 gap-px border-t border-line bg-line sm:grid-cols-2">
          <div class="min-w-0 bg-surface px-6 py-4">
            <dt class="text-[0.75rem] text-fg-subtle">当前节点</dt>
            <dd class="mt-1.5 flex min-w-0 items-center gap-2 text-sm font-medium">
              <template v-if="activeNode">
                <ProtoBadge :protocol="activeNode.protocol" />
                <span class="truncate" :title="activeNode.name">{{ activeNode.name }}</span>
              </template>
              <span v-else class="text-fg-subtle">未选择</span>
            </dd>
          </div>
          <div class="min-w-0 bg-surface px-6 py-4">
            <dt class="text-[0.75rem] text-fg-subtle">路由模式</dt>
            <dd class="mt-1">
              <select
                class="input !py-1.5"
                aria-label="路由模式"
                :value="cfg.routing_mode"
                @change="setRoutingMode(($event.target as HTMLSelectElement).value as RoutingMode)"
              >
                <option v-for="m in ROUTING_MODES" :key="m.value" :value="m.value">{{ m.label }}</option>
              </select>
            </dd>
          </div>
          <div class="min-w-0 bg-surface px-6 py-4">
            <dt class="text-[0.75rem] text-fg-subtle">局域网</dt>
            <dd class="mt-1.5 truncate font-mono text-sm">{{ app.lanIp || '—' }} <span class="text-fg-subtle">({{ app.lanIface }})</span></dd>
          </div>
          <div class="min-w-0 bg-surface px-6 py-4">
            <dt class="text-[0.75rem] text-fg-subtle">本地端口</dt>
            <dd class="mt-1.5 truncate font-mono text-sm">
              TPROXY <span class="text-fg-muted">{{ cfg.tproxy_port }}</span> · SOCKS/HTTP
              <span class="text-fg-muted">{{ cfg.mixed_port }}</span>
            </dd>
          </div>
        </dl>

        <div class="relative flex flex-wrap items-center gap-3 border-t border-line px-6 py-4">
          <button type="button" class="btn" :disabled="!!app.busy" @click="restartCore()">
            <Icon name="refresh" :spin="app.busy === 'restart'" /> 重载核心
          </button>
          <button type="button" class="btn" @click="go('nodes')"><Icon name="globe" /> 选择节点</button>
          <template v-if="app.speedtest.running">
            <div class="ml-auto flex min-w-48 items-center gap-3">
              <div class="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-3">
                <div
                  class="h-full rounded-full bg-accent transition-all"
                  :style="{ width: (app.speedtest.total ? (app.speedtest.done / app.speedtest.total) * 100 : 0) + '%' }"
                ></div>
              </div>
              <span class="font-mono text-[0.78rem] text-fg-muted tabular-nums">{{ app.speedtest.done }}/{{ app.speedtest.total }}</span>
              <button type="button" class="btn btn-danger btn-sm" @click="stopSpeedtest()">停止</button>
            </div>
          </template>
          <button v-else type="button" class="btn btn-primary ml-auto" :disabled="!nodeCount" @click="speedtestAll('real')">
            <Icon name="zap" /> 测速全部节点
          </button>
        </div>
      </section>

      <!-- 实时流量 -->
      <section class="card flex flex-col xl:col-span-7">
        <div class="card-head">
          <h3 class="card-title"><Icon name="activity" class="text-accent" /> 实时流量</h3>
          <span class="text-[0.75rem] text-fg-subtle">最近 {{ app.history.length }} 秒</span>
        </div>
        <div class="card-body flex flex-1 flex-col gap-5">
          <div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <div>
              <div class="flex items-center gap-1.5 text-[0.75rem] text-fg-subtle"><span class="dot bg-info"></span>下行</div>
              <div class="mt-1 font-mono text-[1.6rem] leading-tight font-semibold text-info tabular-nums">{{ formatRate(app.traffic.down_bps) }}</div>
            </div>
            <div>
              <div class="flex items-center gap-1.5 text-[0.75rem] text-fg-subtle"><span class="dot bg-ok"></span>上行</div>
              <div class="mt-1 font-mono text-[1.6rem] leading-tight font-semibold text-ok tabular-nums">{{ formatRate(app.traffic.up_bps) }}</div>
            </div>
            <div>
              <div class="text-[0.75rem] text-fg-subtle">累计下载</div>
              <div class="mt-1 font-mono text-lg text-fg-muted tabular-nums">{{ formatBytes(app.traffic.total_down) }}</div>
            </div>
            <div>
              <div class="text-[0.75rem] text-fg-subtle">累计上传</div>
              <div class="mt-1 font-mono text-lg text-fg-muted tabular-nums">{{ formatBytes(app.traffic.total_up) }}</div>
            </div>
          </div>
          <div class="h-44 min-h-0 flex-1 xl:h-auto xl:min-h-48">
            <Sparkline :up="upSeries" :down="downSeries" />
          </div>
          <p class="text-[0.72rem] text-fg-subtle">统计的是经代理节点转发的流量（来自 Xray 的代理出站计数，不含直连与国内直通）；累计值在核心重启后归零。</p>
        </div>
      </section>

      <!-- 概要卡片 -->
      <div class="grid grid-cols-2 gap-4 xl:col-span-12 xl:grid-cols-4 xl:gap-6">
        <button
          v-for="t in tiles"
          :key="t.key"
          type="button"
          class="card group flex items-center gap-4 p-5 text-left transition-colors hover:border-line-strong hover:bg-surface-2"
          @click="go(t.to)"
        >
          <div class="flex size-12 shrink-0 items-center justify-center rounded-xl" :class="t.tone">
            <Icon :name="t.icon" size="1.5em" />
          </div>
          <div class="min-w-0">
            <div class="text-[0.78rem] text-fg-subtle">{{ t.label }}</div>
            <div class="font-mono text-2xl leading-tight font-semibold tabular-nums">{{ t.value }}</div>
            <div class="truncate text-[0.75rem] text-fg-subtle" :title="t.sub">{{ t.sub }}</div>
          </div>
        </button>
      </div>

      <!-- 健康检查 -->
      <section class="card xl:col-span-5">
        <div class="card-head">
          <h3 class="card-title"><Icon name="shield" class="text-ok" /> 安全与健康</h3>
        </div>
        <ul class="card-body space-y-2.5">
          <li v-for="c in checks" :key="c.key" class="flex items-start gap-3">
            <span class="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full" :class="CHECK_TONE[c.state]">
              <Icon :name="CHECK_ICON[c.state]" size="0.9em" />
            </span>
            <div class="min-w-0">
              <div class="text-sm font-medium">{{ c.label }}</div>
              <div class="text-[0.8rem] leading-relaxed text-fg-muted">{{ c.text }}</div>
            </div>
          </li>
        </ul>
      </section>

      <!-- 延迟排行 -->
      <section class="card xl:col-span-3">
        <div class="card-head">
          <h3 class="card-title"><Icon name="zap" class="text-warn" /> 延迟排行</h3>
          <button type="button" class="btn btn-ghost btn-sm" @click="go('nodes')">全部节点 <Icon name="chevron-right" /></button>
        </div>
        <div class="card-body">
          <ol v-if="ranking.length" class="space-y-1.5">
            <li v-for="(r, i) in ranking" :key="r.node.id">
              <button
                type="button"
                class="group relative flex w-full items-center gap-3 overflow-hidden rounded-lg px-3 py-2 text-left hover:bg-surface-2"
                @click="goToNode(r.node.id)"
              >
                <span
                  class="absolute inset-y-0 left-0 bg-ok/10"
                  :style="{ width: Math.max(6, 100 - r.ms / 8) + '%' }"
                ></span>
                <span class="relative w-4 text-center font-mono text-[0.75rem] text-fg-subtle">{{ i + 1 }}</span>
                <span class="relative min-w-0 flex-1 truncate text-sm" :title="r.node.name">{{ r.node.name }}</span>
                <span class="relative font-mono text-[0.82rem] font-semibold tabular-nums" :class="r.ms < 150 ? 'text-ok' : r.ms < 380 ? 'text-warn' : 'text-orange-400'">{{ r.ms }} ms</span>
              </button>
            </li>
          </ol>
          <div v-else class="flex flex-col items-center gap-3 py-8 text-center">
            <div class="flex size-12 items-center justify-center rounded-full bg-surface-3 text-fg-subtle"><Icon name="zap" size="1.4em" /></div>
            <p class="text-sm text-fg-muted">还没有测速结果</p>
            <button type="button" class="btn btn-sm" :disabled="!nodeCount || app.speedtest.running" @click="speedtestAll('real')">开始真延迟测速</button>
          </div>
        </div>
      </section>

      <!-- 最近日志 -->
      <section class="card xl:col-span-4">
        <div class="card-head">
          <h3 class="card-title"><Icon name="terminal" class="text-info" /> 最近日志</h3>
          <button type="button" class="btn btn-ghost btn-sm" @click="go('logs')">查看全部 <Icon name="chevron-right" /></button>
        </div>
        <div class="card-body">
          <div v-if="recentLogs.length" class="space-y-1 font-mono text-[0.76rem] leading-relaxed">
            <div v-for="l in recentLogs" :key="l.seq" class="flex gap-2.5">
              <span class="shrink-0 text-fg-subtle">{{ formatClock(l.ts) }}</span>
              <span
                class="min-w-0 break-all"
                :class="logTone(l.line) === 'bad' ? 'text-bad' : logTone(l.line) === 'warn' ? 'text-warn' : 'text-fg-muted'"
              >{{ l.line }}</span>
            </div>
          </div>
          <p v-else class="py-8 text-center text-sm text-fg-subtle">暂无日志</p>
        </div>
      </section>
    </div>
  </div>
</template>
