<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted } from 'vue'
import AppShell from './components/AppShell.vue'
import ConfirmDialog from './components/ConfirmDialog.vue'
import ContextMenu from './components/ContextMenu.vue'
import Icon from './components/Icon.vue'
import ImportDialog from './components/ImportDialog.vue'
import Logo from './components/Logo.vue'
import NodeEditor from './components/NodeEditor.vue'
import PreviewDialog from './components/PreviewDialog.vue'
import Toasts from './components/Toasts.vue'
import { app, auth, checkAuth, refreshState } from './stores/app'
import { clearSelection, handleNodesKey, handlePastedText, selectedIds } from './stores/nodes'
import {
  anyModalOpen,
  closeContextMenu,
  closeTopModal,
  confirmState,
  ctx,
  page,
  resolveConfirm,
} from './stores/ui'
import DashboardView from './views/DashboardView.vue'
import DevicesView from './views/DevicesView.vue'
import LoginView from './views/LoginView.vue'
import LogsView from './views/LogsView.vue'
import NodesView from './views/NodesView.vue'
import SettingsView from './views/SettingsView.vue'
import SubsView from './views/SubsView.vue'

const VIEWS = {
  dashboard: DashboardView,
  nodes: NodesView,
  subs: SubsView,
  devices: DevicesView,
  logs: LogsView,
  settings: SettingsView,
}
const view = computed(() => VIEWS[page.value])

/** 焦点在输入框 / 下拉框 / 可编辑区域时，不拦截快捷键与粘贴 */
function isTyping(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null
  if (!el || !el.tagName) return false
  const tag = el.tagName
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable
}

function onKeydown(e: KeyboardEvent) {
  // 确认框优先：Esc 取消(Enter 由获得焦点的按钮自己处理)
  if (confirmState.open) {
    if (e.key === 'Escape') {
      e.preventDefault()
      resolveConfirm(false)
    }
    return
  }
  if (ctx.open) {
    if (e.key === 'Escape') {
      e.preventDefault()
      closeContextMenu()
    }
    return
  }
  if (e.key === 'Escape') {
    if (closeTopModal()) {
      e.preventDefault()
      return
    }
    if (page.value === 'nodes' && selectedIds.value.size > 0 && !isTyping(e.target)) clearSelection()
    return
  }
  if (!auth.authenticated || anyModalOpen.value || isTyping(e.target)) return
  if (page.value === 'nodes') {
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault()
      document.getElementById('node-search')?.focus()
      return
    }
    if (handleNodesKey(e)) e.preventDefault()
  }
}

function onPaste(e: ClipboardEvent) {
  if (!auth.authenticated || anyModalOpen.value || ctx.open || isTyping(e.target)) return
  // 只在会用到节点的页面响应粘贴，免得在日志 / 设置页误触
  if (page.value !== 'nodes' && page.value !== 'dashboard' && page.value !== 'subs') return
  const text = e.clipboardData?.getData('text') || ''
  if (!text.trim()) return
  e.preventDefault()
  void handlePastedText(text)
}

function onVisible() {
  // 标签页从后台回来(或电脑休眠唤醒)后立刻对一次账，而不是等下一个轮询周期
  if (!document.hidden && auth.authenticated) void refreshState()
}

onMounted(() => {
  document.addEventListener('keydown', onKeydown)
  document.addEventListener('paste', onPaste)
  document.addEventListener('visibilitychange', onVisible)
  void checkAuth()
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKeydown)
  document.removeEventListener('paste', onPaste)
  document.removeEventListener('visibilitychange', onVisible)
})
</script>

<template>
  <!-- 启动 / 检查登录态 -->
  <div v-if="auth.checking" class="flex min-h-dvh flex-col items-center justify-center gap-4 bg-bg text-fg-subtle">
    <Logo size="3rem" />
    <div class="flex items-center gap-2 text-sm"><Icon name="loader" spin /> 正在连接路由器面板…</div>
  </div>

  <!-- 连不上后端 -->
  <div v-else-if="auth.error" class="flex min-h-dvh items-center justify-center bg-bg p-6">
    <div class="card max-w-md space-y-4 p-8 text-center">
      <div class="mx-auto flex size-14 items-center justify-center rounded-2xl bg-bad/12 text-bad"><Icon name="alert" size="1.7em" /></div>
      <h1 class="text-lg font-semibold">无法连接到面板</h1>
      <p class="text-sm leading-relaxed whitespace-pre-line text-fg-muted">{{ auth.error }}</p>
      <button type="button" class="btn btn-primary" @click="checkAuth()"><Icon name="refresh" /> 重试</button>
    </div>
  </div>

  <LoginView v-else-if="!auth.authenticated" />

  <AppShell v-else>
    <Transition name="page" mode="out-in">
      <component :is="view" :key="page" />
    </Transition>
  </AppShell>

  <template v-if="auth.authenticated && app.config">
    <NodeEditor />
    <ImportDialog />
    <PreviewDialog />
  </template>
  <ContextMenu />
  <ConfirmDialog />
  <Toasts />
</template>
