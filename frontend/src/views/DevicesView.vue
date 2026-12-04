<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from '../components/Icon.vue'
import Toggle from '../components/Toggle.vue'
import { api, errMsg } from '../lib/api'
import { app, loadState } from '../stores/app'
import { notify } from '../stores/ui'
import type { DeviceAction, DevicePolicy, LanDevice } from '../types'

const online = ref<LanDevice[]>([])
const draft = ref<DevicePolicy[]>([])
const savedSnap = ref('[]')
const loaded = ref(false)
const loading = ref(false)
const saving = ref(false)
const query = ref('')
let timer: number | undefined

const MAC_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/
const normMac = (m: string) => m.trim().toLowerCase().replace(/-/g, ':')
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v))

const dirty = computed(() => JSON.stringify(draft.value) !== savedSnap.value)

async function load(initial = false) {
  loading.value = true
  try {
    const res = await api<{ online: LanDevice[]; policies: DevicePolicy[] }>('/api/devices')
    online.value = res.online || []
    // 自动刷新只更新在线设备列表，绝不覆盖用户正在编辑、还没保存的策略
    if (initial || !dirty.value) {
      draft.value = clone(res.policies || [])
      savedSnap.value = JSON.stringify(draft.value)
    }
    loaded.value = true
  } catch (e) {
    if (initial) notify(errMsg(e), 'err')
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void load(true)
  timer = window.setInterval(() => {
    if (!document.hidden) void load(false)
  }, 20000)
})
onBeforeUnmount(() => window.clearInterval(timer))

const nodes = computed(() => app.config?.nodes ?? [])

function actionValue(a: DeviceAction): string {
  if (a === 'direct') return 'direct'
  if (a === 'proxy') return 'proxy'
  return `node:${a.node}`
}
function setAction(p: DevicePolicy, v: string) {
  p.action = v === 'direct' ? 'direct' : v === 'proxy' ? 'proxy' : { node: v.slice(5) }
}
function nodeMissing(a: DeviceAction): boolean {
  return typeof a === 'object' && !nodes.value.some((n) => n.id === a.node)
}

const issues = computed(() =>
  draft.value.map((p, i) => {
    const mac = normMac(p.mac)
    if (!MAC_RE.test(mac)) return 'MAC 格式应为 aa:bb:cc:dd:ee:ff'
    if (draft.value.findIndex((x) => normMac(x.mac) === mac) !== i) return '该 MAC 已有一条策略'
    return ''
  }),
)
const hasIssue = computed(() => issues.value.some(Boolean))

const policyMacs = computed(() => new Set(draft.value.map((p) => normMac(p.mac))))
const filteredOnline = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return online.value
  return online.value.filter(
    (d) => d.ip.includes(q) || d.mac.toLowerCase().includes(q) || (d.hostname || '').toLowerCase().includes(q),
  )
})

function addFromOnline(d: LanDevice) {
  const mac = normMac(d.mac)
  if (policyMacs.value.has(mac)) return
  draft.value.push({ mac, remark: d.hostname || '', action: 'direct', enabled: true })
}
function addBlank() {
  draft.value.push({ mac: '', remark: '', action: 'direct', enabled: true })
}
function remove(i: number) {
  draft.value.splice(i, 1)
}
function revert() {
  draft.value = JSON.parse(savedSnap.value)
}

async function save() {
  if (hasIssue.value || saving.value) return
  saving.value = true
  try {
    const policies = draft.value.map((p) => ({ ...p, mac: normMac(p.mac), remark: p.remark.trim() }))
    await api('/api/devices', { method: 'PUT', json: { policies } })
    draft.value = clone(policies)
    savedSnap.value = JSON.stringify(draft.value)
    notify(app.config?.proxy_enabled ? '设备策略已保存并生效' : '设备策略已保存（开启代理后生效）')
    await loadState()
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <div class="h-full overflow-y-auto">
    <div class="mx-auto grid max-w-[120rem] gap-6 p-4 sm:p-6 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] xl:p-8">
      <!-- 在线设备 -->
      <section class="card flex min-h-0 flex-col">
        <div class="card-head">
          <h3 class="card-title"><Icon name="wifi" class="text-info" /> 在线设备 <span class="font-mono text-sm text-fg-subtle">{{ online.length }}</span></h3>
          <button type="button" class="btn btn-sm" :disabled="loading" @click="load(false)">
            <Icon name="refresh" :spin="loading" /> 刷新
          </button>
        </div>
        <div class="px-5 pb-3">
          <div class="relative">
            <Icon name="search" class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-fg-subtle" />
            <input v-model="query" type="search" class="input !pl-9" placeholder="按名称 / IP / MAC 过滤" />
          </div>
        </div>
        <div class="min-h-0 flex-1 overflow-auto border-t border-line">
          <div v-if="!loaded" class="p-5"><div class="skeleton h-40"></div></div>
          <p v-else-if="!filteredOnline.length" class="px-5 py-12 text-center text-sm text-fg-subtle">
            {{ online.length ? '没有符合条件的设备' : '未扫描到在线设备（来自 ARP / DHCP 租约）' }}
          </p>
          <table v-else class="tbl tbl-comfortable">
            <thead>
              <tr>
                <th class="pl-5">设备</th>
                <th>IP</th>
                <th class="hidden sm:table-cell">MAC</th>
                <th class="pr-4"></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="d in filteredOnline" :key="d.mac">
                <td class="pl-5 font-medium">
                  <div class="whitespace-nowrap">{{ d.hostname || '未知设备' }}</div>
                  <!-- 手机宽度下把 MAC 折到名称下面，避免整张表被撑出卡片 -->
                  <div class="font-mono text-[0.72rem] font-normal text-fg-subtle sm:hidden">{{ d.mac }}</div>
                </td>
                <td class="font-mono text-[0.82rem] whitespace-nowrap text-fg-muted">{{ d.ip }}</td>
                <td class="hidden font-mono text-[0.78rem] text-fg-subtle sm:table-cell">{{ d.mac }}</td>
                <td class="pr-4 text-right whitespace-nowrap">
                  <span v-if="policyMacs.has(normMac(d.mac))" class="badge bg-ok/15 text-ok">已有策略</span>
                  <button v-else type="button" class="btn btn-sm" @click="addFromOnline(d)"><Icon name="plus" /> 加入策略</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- 策略 -->
      <section class="card flex min-h-0 flex-col">
        <div class="card-head">
          <h3 class="card-title"><Icon name="sliders" class="text-violet" /> 分流策略 <span class="font-mono text-sm text-fg-subtle">{{ draft.length }}</span></h3>
          <button type="button" class="btn btn-sm" @click="addBlank"><Icon name="plus" /> 手动添加</button>
        </div>

        <div v-if="!draft.length" class="mx-5 mb-5 rounded-xl border border-dashed border-line-strong px-6 py-12 text-center text-sm text-fg-muted">
          还没有策略。从左侧「加入策略」，或手动输入 MAC 地址；所有设备默认遵循全局路由模式。
        </div>

        <ul v-else class="space-y-3 px-5 pb-5">
          <li
            v-for="(p, i) in draft"
            :key="i"
            class="grid items-start gap-3 rounded-xl border bg-surface-2 p-4 lg:grid-cols-[auto_11rem_1fr_minmax(12rem,16rem)_auto]"
            :class="issues[i] ? 'border-bad/50' : 'border-line'"
          >
            <div class="flex h-[2.4rem] items-center">
              <Toggle v-model="p.enabled" :label="`启用 ${p.mac}`" />
            </div>
            <div>
              <input
                v-model="p.mac"
                class="input font-mono"
                :class="issues[i] ? '!border-bad' : ''"
                placeholder="aa:bb:cc:dd:ee:ff"
                spellcheck="false"
                aria-label="MAC 地址"
              />
              <p v-if="issues[i]" class="field-hint !text-bad">{{ issues[i] }}</p>
            </div>
            <input v-model="p.remark" class="input" placeholder="备注（如 PS5 / 电视）" aria-label="备注" />
            <div>
              <select class="input" :value="actionValue(p.action)" aria-label="分流方式" @change="setAction(p, ($event.target as HTMLSelectElement).value)">
                <option value="direct">强制直连</option>
                <option value="proxy">跟随全局规则</option>
                <option v-if="nodeMissing(p.action)" :value="actionValue(p.action)">（节点已删除）</option>
                <option v-for="n in nodes" :key="n.id" :value="`node:${n.id}`">走节点：{{ n.name }}</option>
              </select>
            </div>
            <button type="button" class="btn btn-ghost btn-icon text-fg-subtle hover:!text-bad" aria-label="删除策略" @click="remove(i)">
              <Icon name="trash" />
            </button>
          </li>
        </ul>

        <div class="mt-auto flex flex-wrap items-center gap-3 border-t border-line px-5 py-4">
          <p class="mr-auto text-[0.78rem] leading-relaxed text-fg-subtle" :class="dirty ? '!text-warn' : ''">
            {{ dirty ? '有尚未保存的修改' : '修改后点击「保存并应用」生效' }}
          </p>
          <button type="button" class="btn" :disabled="!dirty || saving" @click="revert">还原</button>
          <button type="button" class="btn btn-primary" :disabled="!dirty || hasIssue || saving" @click="save">
            <Icon v-if="saving" name="loader" spin /> 保存并应用
          </button>
        </div>
      </section>

      <section class="card xl:col-span-2">
        <div class="card-body !pt-5">
          <h3 class="mb-2 text-sm font-semibold">分流方式说明</h3>
          <ul class="grid gap-x-8 gap-y-2 text-[0.82rem] leading-relaxed text-fg-muted lg:grid-cols-3">
            <li><b class="text-fg">强制直连</b>：该设备的流量完全不经过代理，常用于游戏主机（保 NAT 类型）、智能家居、电视盒子。按 MAC 匹配，换 IP 也生效。</li>
            <li><b class="text-fg">走节点</b>：该设备固定使用指定节点，不受全局活动节点影响。它按设备<em>当前 IP</em> 匹配，设备 IP 变化后请点顶栏「重载核心」，建议先给它绑定静态 IP。</li>
            <li><b class="text-fg">跟随全局规则</b>：不做特殊处理，与其它设备一样遵循路由模式（仅作占位，可直接删除这条策略）。</li>
          </ul>
        </div>
      </section>
    </div>
  </div>
</template>
