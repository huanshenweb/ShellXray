<script setup lang="ts">
import { computed } from 'vue'
import { ROUTING_MODES, formatRate } from '../lib/format'
import { PAGES, go, page, prefs } from '../stores/ui'
import {
  activeNode,
  app,
  logout,
  proxyState,
  restartCore,
  setRoutingMode,
  toggleProxy,
} from '../stores/app'
import { triggerClipboardImport } from '../stores/nodes'
import type { RoutingMode } from '../types'
import Icon from './Icon.vue'
import Logo from './Logo.vue'
import Toggle from './Toggle.vue'

const cur = computed(() => PAGES.find((p) => p.key === page.value) ?? PAGES[0])

/** 正在执行开关 / 重载：立即给出反馈(后端预检 + 启动 Xray 需要 1~4 秒) */
const busyText = computed(() =>
  app.busy === 'toggle' ? '正在切换…' : app.busy === 'restart' ? '正在重载…' : '',
)
const transitional = computed(() => !!busyText.value || proxyState.value === 'recovering')
const stateText = computed(
  () =>
    busyText.value ||
    (proxyState.value === 'on' ? '代理运行中' : proxyState.value === 'recovering' ? '正在恢复…' : '已关闭 · 直连'),
)
const stateSub = computed(() => {
  if (busyText.value) return '预检并应用配置，请稍候'
  if (proxyState.value === 'on') return activeNode.value?.name || ''
  if (proxyState.value === 'recovering') return '自动重试中'
  return '全屋直连'
})
const stateBox = computed(() =>
  transitional.value
    ? 'border-warn/40 bg-warn/10'
    : proxyState.value === 'on'
      ? 'border-ok/35 bg-ok/10'
      : 'border-line bg-surface-2',
)
const dotTone = computed(() =>
  transitional.value ? 'bg-warn dot-live' : proxyState.value === 'on' ? 'bg-ok dot-live' : 'bg-fg-subtle',
)

const THEME_LABEL = { auto: '跟随系统', dark: '深色', light: '浅色' } as const
const themeIcon = computed(() => (prefs.theme === 'light' ? 'sun' : prefs.theme === 'dark' ? 'moon' : 'monitor'))
function cycleTheme() {
  prefs.theme = prefs.theme === 'auto' ? 'light' : prefs.theme === 'light' ? 'dark' : 'auto'
}

const banner = computed(() => {
  if (app.circuitOpen) {
    return {
      tone: 'bad',
      text: '看门狗已触发熔断：透明代理已强制回退为直连，网络不受影响。请先查看日志排查原因，再重新开启代理。',
    }
  }
  if (proxyState.value === 'recovering') {
    return {
      tone: 'warn',
      text: 'Xray 核心当前没有在运行，面板正在自动恢复（最多重试 3 次，仍失败会自动关闭代理并回到直连）。',
    }
  }
  return null
})
</script>

<template>
  <div class="flex h-dvh w-full overflow-hidden bg-bg text-fg">
    <!-- 侧栏：宽屏显示完整导航；中等宽度收成图标栏；手机端换成底部标签栏 -->
    <aside class="hidden shrink-0 flex-col border-r border-line bg-surface md:flex md:w-[4.75rem] xl:w-[15.5rem]">
      <div class="flex h-16 shrink-0 items-center justify-center gap-3 px-3 xl:justify-start xl:px-5">
        <Logo size="2rem" />
        <div class="hidden min-w-0 xl:block">
          <div class="text-[1.05rem] leading-tight font-semibold tracking-tight">ShellXray</div>
          <div class="truncate text-[0.7rem] text-fg-subtle">Xray {{ app.xrayVersion || '—' }}</div>
        </div>
      </div>

      <nav class="flex flex-1 flex-col gap-1 px-2.5 py-3 xl:px-3" aria-label="主导航">
        <button
          v-for="p in PAGES"
          :key="p.key"
          type="button"
          class="nav-item justify-center xl:justify-start"
          :aria-current="page === p.key ? 'page' : undefined"
          :title="p.label"
          @click="go(p.key)"
        >
          <Icon :name="p.icon" size="1.3em" />
          <span class="hidden xl:inline">{{ p.label }}</span>
        </button>
      </nav>

      <div class="space-y-3 border-t border-line p-3">
        <div class="hidden rounded-xl border border-line bg-surface-2 p-3 text-[0.78rem] xl:block">
          <div class="flex items-center gap-2">
            <span class="dot" :class="dotTone"></span>
            <span class="truncate font-medium">{{ activeNode?.name || '未选择节点' }}</span>
          </div>
          <div class="mt-2 grid grid-cols-2 gap-1 font-mono tabular-nums">
            <span class="truncate text-info" title="下行">↓ {{ formatRate(app.traffic.down_bps) }}</span>
            <span class="truncate text-ok" title="上行">↑ {{ formatRate(app.traffic.up_bps) }}</span>
          </div>
        </div>
        <div class="flex items-center justify-center gap-2 text-[0.72rem] xl:justify-start" :class="app.sse ? 'text-fg-subtle' : 'text-warn'">
          <span class="dot" :class="app.sse ? 'bg-ok' : 'bg-warn'"></span>
          <span class="hidden xl:inline">{{ app.sse ? '实时连接正常' : '实时连接断开，轮询中' }}</span>
        </div>
      </div>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header
        class="flex h-16 shrink-0 items-center gap-3 border-b border-line bg-surface/85 px-4 backdrop-blur md:gap-4 xl:px-8"
      >
        <div class="flex min-w-0 items-center gap-3 md:hidden">
          <Logo size="1.8rem" />
        </div>
        <div class="min-w-0">
          <h1 class="truncate text-[1.15rem] leading-tight font-semibold tracking-tight">{{ cur.label }}</h1>
          <p class="hidden truncate text-[0.78rem] text-fg-subtle lg:block">{{ cur.desc }}</p>
        </div>

        <div class="ml-auto flex items-center gap-2 md:gap-3">
          <label class="hidden items-center gap-2 text-[0.8rem] text-fg-subtle xl:flex">
            路由
            <select
              class="input !w-auto !py-1.5"
              :value="app.config?.routing_mode"
              :title="ROUTING_MODES.find((m) => m.value === app.config?.routing_mode)?.hint"
              @change="setRoutingMode(($event.target as HTMLSelectElement).value as RoutingMode)"
            >
              <option v-for="m in ROUTING_MODES" :key="m.value" :value="m.value">{{ m.label }}</option>
            </select>
          </label>

          <div class="flex items-center gap-3 rounded-xl border px-3 py-1.5 transition-colors" :class="stateBox">
            <span class="dot" :class="dotTone"></span>
            <div class="hidden leading-tight sm:block">
              <div class="text-[0.82rem] font-semibold whitespace-nowrap">{{ stateText }}</div>
              <div class="max-w-[11rem] truncate text-[0.7rem] text-fg-subtle">{{ stateSub }}</div>
            </div>
            <Toggle
              :model-value="!!app.config?.proxy_enabled"
              :disabled="!!app.busy"
              label="透明代理总开关"
              @update:model-value="toggleProxy()"
            />
          </div>

          <button
            type="button"
            class="btn btn-ghost btn-icon hidden md:inline-flex"
            title="从剪贴板导入节点 (Ctrl+V)"
            @click="triggerClipboardImport()"
          >
            <Icon name="clipboard" size="1.25em" />
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            title="重载 Xray 核心与防火墙规则"
            :disabled="!!app.busy"
            @click="restartCore()"
          >
            <Icon name="refresh" size="1.25em" :spin="app.busy === 'restart'" />
          </button>
          <button
            type="button"
            class="btn btn-ghost btn-icon"
            :title="`主题：${THEME_LABEL[prefs.theme]}（点击切换）`"
            @click="cycleTheme"
          >
            <Icon :name="themeIcon" size="1.25em" />
          </button>
          <button type="button" class="btn btn-ghost btn-icon" title="退出登录" @click="logout()">
            <Icon name="logout" size="1.25em" />
          </button>
        </div>
      </header>

      <div
        v-if="banner"
        class="flex items-start gap-2.5 border-b px-4 py-2.5 text-sm xl:px-8"
        :class="banner.tone === 'bad' ? 'border-bad/30 bg-bad/10 text-bad' : 'border-warn/30 bg-warn/10 text-warn'"
        role="alert"
      >
        <Icon name="alert" class="mt-0.5" />
        <span>{{ banner.text }}</span>
      </div>

      <main class="min-h-0 flex-1 overflow-hidden">
        <slot />
      </main>

      <nav class="flex shrink-0 border-t border-line bg-surface md:hidden" aria-label="主导航">
        <button
          v-for="p in PAGES"
          :key="p.key"
          type="button"
          class="flex flex-1 flex-col items-center gap-0.5 py-2 text-[0.68rem] transition-colors"
          :class="page === p.key ? 'text-accent' : 'text-fg-subtle'"
          @click="go(p.key)"
        >
          <Icon :name="p.icon" size="1.35em" />
          {{ p.label.slice(0, 4) }}
        </button>
      </nav>
    </div>
  </div>
</template>
