<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import Icon from '../components/Icon.vue'
import { copyToClipboard } from '../lib/clipboard'
import { formatClock, logTone } from '../lib/format'
import { app, clearLogs } from '../stores/app'
import { askConfirm, notify } from '../stores/ui'

const source = ref('all')
const query = ref('')
const follow = ref(true)
const box = ref<HTMLElement | null>(null)

const sources = computed(() => ['all', ...new Set(app.logs.map((l) => l.source))])
const list = computed(() => {
  const q = query.value.trim().toLowerCase()
  return app.logs.filter(
    (l) => (source.value === 'all' || l.source === source.value) && (!q || l.line.toLowerCase().includes(q)),
  )
})

function scrollBottom() {
  nextTick(() => {
    const el = box.value
    if (el) el.scrollTop = el.scrollHeight
  })
}

function onScroll() {
  const el = box.value
  if (!el) return
  // 用户向上翻看历史时暂停自动跟随；回到底部再恢复
  follow.value = el.scrollTop + el.clientHeight >= el.scrollHeight - 48
}

function resumeFollow() {
  follow.value = true
  scrollBottom()
}

onMounted(scrollBottom)
// 日志环形缓冲满了之后条数不再变化，所以用最新一条的序号作为「有新日志」的信号
watch(
  () => app.logs[app.logs.length - 1]?.seq,
  () => {
    if (follow.value) scrollBottom()
  },
)
watch([source, query], () => {
  if (follow.value) scrollBottom()
})

const SOURCE_TONE: Record<string, string> = {
  xray: 'bg-info/15 text-info',
  system: 'bg-accent/15 text-accent',
  firewall: 'bg-warn/15 text-warn',
}

function plainText(): string {
  return list.value.map((l) => `${formatClock(l.ts)} [${l.source}] ${l.line}`).join('\n')
}

async function copyAll() {
  if (!list.value.length) return
  const ok = await copyToClipboard(plainText())
  if (ok) notify(`已复制 ${list.value.length} 行日志`)
  else notify('复制失败', 'err')
}

function download() {
  if (!list.value.length) return
  const blob = new Blob([plainText() + '\n'], { type: 'text/plain;charset=utf-8' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = `shellxray-logs-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.txt`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

async function clear() {
  const ok = await askConfirm({
    title: '清空日志？',
    message: '只会清空面板内存里保留的日志缓冲，不影响 Xray 与防火墙的运行。',
    okText: '清空',
    danger: true,
  })
  if (ok) await clearLogs()
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col p-4 sm:p-6 xl:p-8">
    <section class="card flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3.5">
        <div class="inline-flex gap-1 rounded-xl border border-line bg-surface-2 p-1">
          <button
            v-for="s in sources"
            :key="s"
            type="button"
            class="rounded-lg px-3 py-1 text-[0.82rem] font-medium whitespace-nowrap transition-colors"
            :class="source === s ? 'bg-accent text-accent-fg' : 'text-fg-muted hover:bg-surface-3 hover:text-fg'"
            @click="source = s"
          >
            {{ s === 'all' ? '全部' : s }}
          </button>
        </div>
        <div class="relative w-full sm:w-72">
          <Icon name="search" class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-fg-subtle" />
          <input v-model="query" type="search" class="input !pl-9" placeholder="过滤日志…" />
        </div>
        <span class="text-[0.78rem] text-fg-subtle">{{ list.length }} / {{ app.logs.length }} 行</span>

        <div class="ml-auto flex flex-wrap items-center gap-2">
          <button
            type="button"
            class="btn btn-sm"
            :class="follow ? '!border-accent/50 !text-accent' : ''"
            @click="resumeFollow"
          >
            <Icon name="arrow-down" /> {{ follow ? '跟随最新' : '回到底部' }}
          </button>
          <button type="button" class="btn btn-sm" :disabled="!list.length" @click="copyAll"><Icon name="copy" /> 复制</button>
          <button type="button" class="btn btn-sm" :disabled="!list.length" @click="download"><Icon name="download" /> 下载</button>
          <button type="button" class="btn btn-danger btn-sm" :disabled="!app.logs.length" @click="clear">
            <Icon name="broom" /> 清空
          </button>
        </div>
      </div>

      <div ref="box" class="min-h-0 flex-1 overflow-auto bg-bg/60 py-2" @scroll.passive="onScroll">
        <p v-if="!list.length" class="px-6 py-16 text-center text-sm text-fg-subtle">
          {{ app.logs.length ? '没有符合过滤条件的日志' : '暂无日志' }}
        </p>
        <div
          v-for="l in list"
          :key="l.seq"
          class="flex gap-3 px-5 py-[0.18rem] font-mono text-[0.8rem] leading-relaxed hover:bg-surface-2/70"
        >
          <span class="w-[4.6rem] shrink-0 text-fg-subtle tabular-nums">{{ formatClock(l.ts) }}</span>
          <span
            class="badge h-fit w-[4.4rem] shrink-0 justify-center !rounded !py-0 !text-[0.66rem] font-sans"
            :class="SOURCE_TONE[l.source] ?? 'bg-surface-3 text-fg-muted'"
          >{{ l.source }}</span>
          <span
            class="min-w-0 flex-1 break-all whitespace-pre-wrap"
            :class="logTone(l.line) === 'bad' ? 'text-bad' : logTone(l.line) === 'warn' ? 'text-warn' : 'text-fg-muted'"
          >{{ l.line }}</span>
        </div>
      </div>
    </section>
  </div>
</template>
