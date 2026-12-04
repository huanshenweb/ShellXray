<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import Icon from '../components/Icon.vue'
import { copyToClipboard } from '../lib/clipboard'
import { formatDateTime, relativeTime, urlHost } from '../lib/format'
import { app } from '../stores/app'
import { groupTab } from '../stores/nodes'
import { createSub, refreshSub, removeSub, subBusy } from '../stores/subs'
import { go, notify, subPrefill } from '../stores/ui'
import type { Subscription } from '../types'

const name = ref('')
const url = ref('')
const touched = ref(false)
const urlEl = ref<HTMLInputElement | null>(null)

// 在其它页面粘贴了订阅链接：跳到这里时已经预填好
watch(
  subPrefill,
  (v) => {
    if (!v) return
    url.value = v
    subPrefill.value = ''
    nextTick(() => urlEl.value?.focus())
  },
  { immediate: true },
)

const urlOk = computed(() => /^https?:\/\/\S+$/i.test(url.value.trim()))
const subs = computed(() => app.config?.subscriptions ?? [])

const counts = computed(() => {
  const m = new Map<string, number>()
  for (const n of app.config?.nodes ?? []) if (n.sub_id) m.set(n.sub_id, (m.get(n.sub_id) ?? 0) + 1)
  return m
})

const FETCH_MODE: Record<string, string> = {
  proxy_then_direct: '代理优先，失败自动回退直连',
  direct_then_proxy: '直连优先，失败自动走代理',
  direct_only: '仅直连',
  proxy_only: '仅走代理',
}

async function add() {
  touched.value = true
  if (!urlOk.value || subBusy.value) return
  const ok = await createSub(name.value.trim(), url.value.trim())
  if (ok) {
    name.value = ''
    url.value = ''
    touched.value = false
  }
}

function viewNodes(s: Subscription) {
  groupTab.value = s.id
  go('nodes')
}

async function copyUrl(s: Subscription) {
  const ok = await copyToClipboard(s.url)
  if (ok) notify('已复制订阅地址')
  else notify('复制失败', 'err')
}

// 查看完整地址(含 token)需要用户主动点击，平时只显示域名
const revealed = ref<Set<string>>(new Set())
function toggleReveal(id: string) {
  const s = new Set(revealed.value)
  if (s.has(id)) s.delete(id)
  else s.add(id)
  revealed.value = s
}
</script>

<template>
  <div class="h-full overflow-y-auto">
    <div class="mx-auto max-w-[120rem] space-y-6 p-4 sm:p-6 xl:p-8">
      <!-- 添加订阅 -->
      <section class="card">
        <div class="card-head">
          <h3 class="card-title"><Icon name="plus" class="text-accent" /> 添加订阅</h3>
          <span class="text-[0.78rem] text-fg-subtle hidden sm:inline">
            拉取方式：{{ FETCH_MODE[app.config?.sub_fetch_mode ?? 'proxy_then_direct'] }}
            <button type="button" class="ml-1 text-accent hover:underline" @click="go('settings')">修改</button>
          </span>
        </div>
        <form class="card-body grid gap-4 lg:grid-cols-[14rem_1fr_auto] lg:items-end" @submit.prevent="add">
          <div>
            <label class="field-label" for="sub-name">备注名（可选）</label>
            <input id="sub-name" v-model="name" class="input" placeholder="如：主力机场" />
          </div>
          <div>
            <label class="field-label" for="sub-url">订阅地址</label>
            <input
              id="sub-url"
              ref="urlEl"
              v-model="url"
              class="input font-mono"
              :class="touched && !urlOk ? '!border-bad' : ''"
              placeholder="https://…"
              spellcheck="false"
              autocomplete="off"
            />
          </div>
          <button type="submit" class="btn btn-primary" :disabled="subBusy || !url.trim()">
            <Icon v-if="subBusy" name="loader" spin /> 添加并拉取
          </button>
          <p v-if="touched && !urlOk" class="field-hint !text-bad lg:col-span-3 !mt-0">订阅地址必须以 http:// 或 https:// 开头</p>
        </form>
      </section>

      <!-- 订阅列表 -->
      <section>
        <div class="mb-4 flex items-center justify-between gap-3">
          <h2 class="text-base font-semibold">我的订阅 <span class="ml-1 font-mono text-sm text-fg-subtle">{{ subs.length }}</span></h2>
          <button type="button" class="btn" :disabled="subBusy || !subs.length" @click="refreshSub()">
            <Icon name="refresh" :spin="subBusy" /> 全部更新
          </button>
        </div>

        <div v-if="!subs.length" class="card flex flex-col items-center gap-3 px-6 py-16 text-center">
          <div class="flex size-14 items-center justify-center rounded-2xl bg-info/12 text-info"><Icon name="rss" size="1.7em" /></div>
          <p class="font-medium">尚未添加订阅</p>
          <p class="max-w-md text-sm leading-relaxed text-fg-muted">
            在上方填入机场给的订阅地址，面板会拉取并同步其中的节点；以后点「更新」即可刷新。
          </p>
        </div>

        <div v-else class="grid gap-5 md:grid-cols-2 2xl:grid-cols-3">
          <article v-for="s in subs" :key="s.id" class="card flex flex-col p-5">
            <div class="flex items-start gap-3.5">
              <div class="flex size-11 shrink-0 items-center justify-center rounded-xl bg-info/12 text-info">
                <Icon name="rss" size="1.3em" />
              </div>
              <div class="min-w-0 flex-1">
                <h3 class="truncate font-semibold" :title="s.name">{{ s.name || '未命名订阅' }}</h3>
                <p
                  class="mt-0.5 font-mono text-[0.76rem] text-fg-subtle"
                  :class="revealed.has(s.id) ? 'break-all' : 'truncate'"
                >
                  {{ revealed.has(s.id) ? s.url : urlHost(s.url) }}
                </p>
              </div>
            </div>

            <dl class="mt-5 grid grid-cols-2 gap-4 text-sm">
              <div>
                <dt class="text-[0.75rem] text-fg-subtle">节点数</dt>
                <dd class="mt-0.5 font-mono text-xl font-semibold tabular-nums">{{ counts.get(s.id) ?? 0 }}</dd>
              </div>
              <div>
                <dt class="text-[0.75rem] text-fg-subtle">最近更新</dt>
                <dd class="mt-1 text-sm" :title="formatDateTime(s.last_updated)">{{ relativeTime(s.last_updated) }}</dd>
              </div>
            </dl>

            <div class="mt-5 flex flex-wrap items-center gap-2">
              <button type="button" class="btn btn-sm" :disabled="subBusy" @click="refreshSub(s.id)">
                <Icon name="refresh" /> 更新
              </button>
              <button type="button" class="btn btn-sm" @click="viewNodes(s)"><Icon name="globe" /> 查看节点</button>
              <button type="button" class="btn btn-ghost btn-sm" @click="toggleReveal(s.id)">
                <Icon :name="revealed.has(s.id) ? 'eye-off' : 'eye'" /> {{ revealed.has(s.id) ? '隐藏地址' : '显示地址' }}
              </button>
              <button type="button" class="btn btn-ghost btn-sm" @click="copyUrl(s)"><Icon name="copy" /> 复制</button>
              <button type="button" class="btn btn-danger btn-sm ml-auto" @click="removeSub(s.id)">
                <Icon name="trash" /> 删除
              </button>
            </div>
          </article>
        </div>
      </section>
    </div>
  </div>
</template>
