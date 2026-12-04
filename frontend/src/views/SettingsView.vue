<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import Icon from '../components/Icon.vue'
import Segmented from '../components/Segmented.vue'
import SettingRow from '../components/SettingRow.vue'
import Toggle from '../components/Toggle.vue'
import { errMsg } from '../lib/api'
import { ROUTING_MODES, clampInt, formatBytes } from '../lib/format'
import {
  DEFAULT_SPEEDTEST_URL,
  app,
  changePassword,
  logout,
  restartCore,
  saveSettings,
  uploadCoreFiles,
} from '../stores/app'
import { notify, prefs } from '../stores/ui'
import type { AppConfig } from '../types'

// ───────────────────────── 界面偏好(只保存在本机浏览器) ─────────────────────────
const THEMES = [
  { value: 'auto', label: '跟随系统' },
  { value: 'dark', label: '深色' },
  { value: 'light', label: '浅色' },
] as const
const DENSITIES = [
  { value: 'comfortable', label: '宽松' },
  { value: 'compact', label: '紧凑' },
] as const
const scalePct = computed(() => Math.round(prefs.scale * 100))

// ───────────────────────── 设置草稿 ─────────────────────────
const KEYS = [
  'routing_mode',
  'tproxy_enabled',
  'block_quic_foreign',
  'block_ipv6_leak',
  'disable_ech',
  'bt_direct',
  'sub_fetch_mode',
  'sub_user_agent',
  'speedtest_url',
  'speedtest_concurrency',
  'speedtest_timeout_secs',
  'tproxy_port',
  'mixed_port',
  'mixed_allow_lan',
  'dns_port',
] as const
type Draft = Required<Pick<AppConfig, (typeof KEYS)[number]>>

function pick(c: AppConfig | null): Draft {
  return {
    routing_mode: c?.routing_mode ?? 'bypass_cn',
    tproxy_enabled: c?.tproxy_enabled ?? true,
    block_quic_foreign: c?.block_quic_foreign ?? true,
    block_ipv6_leak: c?.block_ipv6_leak ?? true,
    disable_ech: c?.disable_ech ?? true,
    bt_direct: c?.bt_direct ?? true,
    sub_fetch_mode: c?.sub_fetch_mode ?? 'proxy_then_direct',
    sub_user_agent: c?.sub_user_agent ?? '',
    speedtest_url: c?.speedtest_url ?? DEFAULT_SPEEDTEST_URL,
    speedtest_concurrency: c?.speedtest_concurrency ?? 6,
    speedtest_timeout_secs: c?.speedtest_timeout_secs ?? 8,
    tproxy_port: c?.tproxy_port ?? 12345,
    mixed_port: c?.mixed_port ?? 10808,
    mixed_allow_lan: !!c?.mixed_allow_lan,
    dns_port: c?.dns_port ?? 5353,
  }
}
const snapOf = (d: Draft) => JSON.stringify(KEYS.map((k) => d[k]))

const draft = reactive<Draft>(pick(app.config))
const serverSnap = computed(() => snapOf(pick(app.config)))
const dirty = computed(() => snapOf(draft) !== serverSnap.value)

// 草稿此前与服务器一致(没有未保存的修改)时，跟随服务器更新(例如顶栏切换了路由模式)；有修改则保留用户的编辑
watch(serverSnap, (_now, prev) => {
  if (snapOf(draft) === prev) Object.assign(draft, pick(app.config))
})

function revert() {
  Object.assign(draft, pick(app.config))
}

const PORT_LABEL: Record<string, string> = { tproxy_port: '透明代理端口', mixed_port: 'SOCKS/HTTP 端口', dns_port: 'DNS 端口' }
const portErrors = computed(() => {
  const e: Record<string, string> = {}
  const items: [string, number][] = [
    ['tproxy_port', Number(draft.tproxy_port)],
    ['mixed_port', Number(draft.mixed_port)],
    ['dns_port', Number(draft.dns_port)],
  ]
  for (const [k, v] of items) {
    if (!Number.isInteger(v) || v < 1024 || v > 65535) e[k] = '范围 1024–65535'
  }
  const metrics = app.config?.metrics_port
  for (let i = 0; i < items.length; i++) {
    if (e[items[i][0]]) continue
    for (let j = i + 1; j < items.length; j++) {
      if (!e[items[j][0]] && items[i][1] === items[j][1]) e[items[j][0]] = `与${PORT_LABEL[items[i][0]]}重复`
    }
    if (metrics && items[i][1] === metrics) e[items[i][0]] = `与统计端口 ${metrics} 重复`
  }
  return e
})
const hasError = computed(() => Object.keys(portErrors.value).length > 0)

const saving = ref(false)
async function save() {
  if (!dirty.value || hasError.value || saving.value) return
  saving.value = true
  try {
    await saveSettings({
      ...draft,
      tproxy_port: Number(draft.tproxy_port),
      mixed_port: Number(draft.mixed_port),
      dns_port: Number(draft.dns_port),
      speedtest_concurrency: clampInt(draft.speedtest_concurrency, 1, 32, 6),
      speedtest_timeout_secs: clampInt(draft.speedtest_timeout_secs, 3, 30, 8),
    })
    // 以服务端回读的值为准(例如空的测速地址会被还原为默认值)
    Object.assign(draft, pick(app.config))
    notify(app.config?.proxy_enabled ? '设置已保存并生效' : '设置已保存')
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    saving.value = false
  }
}

const SPEEDTEST_URL_PRESETS = [
  'https://www.google.com/generate_204',
  'https://www.gstatic.com/generate_204',
  'https://cp.cloudflare.com/generate_204',
  'https://connectivitycheck.gstatic.com/generate_204',
  'http://www.msftconnecttest.com/connecttest.txt',
]

// ───────────────────────── 核心与数据库上传 ─────────────────────────
type SlotKey = 'xray' | 'geoip' | 'geosite'
const SLOTS: { key: SlotKey; as: 'xray' | 'geoip.dat' | 'geosite.dat'; label: string; hint: string }[] = [
  { key: 'xray', as: 'xray', label: 'Xray 核心', hint: '适用于路由器架构(aarch64)的可执行文件，约 25–35 MB' },
  { key: 'geoip', as: 'geoip.dat', label: 'geoip.dat', hint: '国内 IP 库，约 10 MB' },
  { key: 'geosite', as: 'geosite.dat', label: 'geosite.dat', hint: '域名分流库，约 5–10 MB' },
]
const picked = reactive<Record<SlotKey, File | null>>({ xray: null, geoip: null, geosite: null })
const uploading = ref(false)
const needsRestart = ref(false)
const pickedCount = computed(() => SLOTS.filter((s) => picked[s.key]).length)
/** 三个 <input type=file> 的 DOM 引用：上传完要清空，否则再次选择同一个文件不会触发 change */
const fileEls: Partial<Record<SlotKey, HTMLInputElement | null>> = {}

function onPick(key: SlotKey, ev: Event) {
  const input = ev.target as HTMLInputElement
  picked[key] = input.files?.[0] ?? null
}

function clearPicked() {
  for (const s of SLOTS) {
    picked[s.key] = null
    const el = fileEls[s.key]
    if (el) el.value = ''
  }
}

async function upload() {
  const files = SLOTS.filter((s) => picked[s.key]).map((s) => ({ file: picked[s.key] as File, as: s.as }))
  if (!files.length || uploading.value) return
  uploading.value = true
  try {
    const res = await uploadCoreFiles(files)
    clearPicked()
    needsRestart.value = res.needs_restart
    notify(`已上传：${res.uploaded.join('、')}${res.xray_version ? `（核心版本 ${res.xray_version}）` : ''}`, 'ok', 6000)
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    uploading.value = false
  }
}

async function reloadNow() {
  await restartCore()
  needsRestart.value = false
}

// ───────────────────────── 修改密码 ─────────────────────────
const pw = reactive({ old: '', next: '', confirm: '' })
const pwBusy = ref(false)
const pwShort = computed(() => pw.next.length > 0 && pw.next.length < 6)
const pwMismatch = computed(() => pw.confirm !== '' && pw.confirm !== pw.next)
const pwOk = computed(() => !!pw.old && pw.next.length >= 6 && pw.next === pw.confirm && !pwBusy.value)

async function submitPw() {
  if (!pwOk.value) return
  pwBusy.value = true
  try {
    await changePassword(pw.old, pw.next)
    pw.old = pw.next = pw.confirm = ''
    notify('管理密码已修改；其他已登录的设备已退出')
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    pwBusy.value = false
  }
}

const sysRows = computed<[string, string][]>(() => {
  const c = app.config
  if (!c) return []
  return [
    ['Xray 核心', app.xrayVersion ? `v${app.xrayVersion}` : '未检测到'],
    ['局域网接口', `${app.lanIface}${app.lanIp ? ` · ${app.lanIp}` : ''}`],
    ['局域网网段', app.lanCidrs.join('、') || '—'],
    ['分流数据库', app.hasGeo ? '已就绪' : '未上传'],
    ['国内网段(硬件加速)', app.cn4Count ? `${app.cn4Count} 条` : c.proxy_enabled ? '未装载' : '代理关闭，无需装载'],
    ['统计端口(固定)', `127.0.0.1:${c.metrics_port}`],
    ['配置版本', `r${c.revision}`],
  ]
})
</script>

<template>
  <div class="h-full overflow-y-auto">
    <div class="mx-auto max-w-[120rem] p-4 sm:p-6 xl:p-8" :class="dirty ? 'pb-28' : ''">
      <div class="grid items-start gap-6 xl:grid-cols-2">
        <!-- 左列：行为与网络 -->
        <div class="space-y-6">
          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="globe2" class="text-accent" /> 路由模式</h3></div>
            <div class="card-body grid gap-3 sm:grid-cols-2">
              <button
                v-for="m in ROUTING_MODES"
                :key="m.value"
                type="button"
                class="rounded-xl border p-4 text-left transition-colors"
                :class="
                  draft.routing_mode === m.value
                    ? 'border-accent bg-accent/10'
                    : 'border-line bg-surface-2 hover:border-line-strong'
                "
                :aria-pressed="draft.routing_mode === m.value"
                @click="draft.routing_mode = m.value"
              >
                <div class="flex items-center justify-between">
                  <span class="text-sm font-semibold">{{ m.label }}</span>
                  <Icon v-if="draft.routing_mode === m.value" name="check" class="text-accent" />
                </div>
                <p class="mt-1 text-[0.8rem] leading-relaxed text-fg-subtle">{{ m.hint }}</p>
              </button>
            </div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="shield" class="text-ok" /> 透明代理与防泄漏</h3></div>
            <div class="card-body divide-y divide-line">
              <SettingRow title="启用局域网 TPROXY 透明代理" desc="关闭后仅保留本机 SOCKS/HTTP 代理端口，局域网流量不再被劫持。">
                <Toggle v-model="draft.tproxy_enabled" label="启用 TPROXY 透明代理" />
              </SettingRow>
              <SettingRow title="阻断公网 IPv6 旁路泄漏" desc="强烈建议开启：否则设备可经 IPv6 直连，绕过代理。">
                <Toggle v-model="draft.block_ipv6_leak" label="阻断 IPv6 泄漏" />
              </SettingRow>
              <SettingRow title="拦截国外 UDP 443（禁 QUIC）" desc="让浏览器的 QUIC 回退到标准 TLS，使分流与嗅探可靠生效。">
                <Toggle v-model="draft.block_quic_foreign" label="拦截国外 QUIC" />
              </SettingRow>
              <SettingRow title="过滤 HTTPS / SVCB 记录" desc="避免 ECH 等记录导致域名分流失效。">
                <Toggle v-model="draft.disable_ech" label="过滤 HTTPS/SVCB 记录" />
              </SettingRow>
              <SettingRow title="BT / PT 流量强制直连" desc="嗅探到 BitTorrent 后直连，避免跑满内存、拖垮节点或导致封号。">
                <Toggle v-model="draft.bt_direct" label="BT 强制直连" />
              </SettingRow>
            </div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="router" class="text-info" /> 端口与访问</h3></div>
            <div class="card-body space-y-5">
              <div class="grid gap-4 sm:grid-cols-3">
                <div>
                  <label class="field-label" for="p-tp">透明代理端口</label>
                  <input id="p-tp" v-model.number="draft.tproxy_port" type="number" min="1024" max="65535" class="input font-mono" :class="portErrors.tproxy_port ? '!border-bad' : ''" />
                  <p v-if="portErrors.tproxy_port" class="field-hint !text-bad">{{ portErrors.tproxy_port }}</p>
                </div>
                <div>
                  <label class="field-label" for="p-mx">SOCKS/HTTP 端口</label>
                  <input id="p-mx" v-model.number="draft.mixed_port" type="number" min="1024" max="65535" class="input font-mono" :class="portErrors.mixed_port ? '!border-bad' : ''" />
                  <p v-if="portErrors.mixed_port" class="field-hint !text-bad">{{ portErrors.mixed_port }}</p>
                </div>
                <div>
                  <label class="field-label" for="p-dns">DNS 端口</label>
                  <input id="p-dns" v-model.number="draft.dns_port" type="number" min="1024" max="65535" class="input font-mono" :class="portErrors.dns_port ? '!border-bad' : ''" />
                  <p v-if="portErrors.dns_port" class="field-hint !text-bad">{{ portErrors.dns_port }}</p>
                </div>
              </div>
              <div class="border-t border-line pt-4">
                <SettingRow
                  title="允许局域网使用 SOCKS/HTTP 代理端口"
                  desc="默认只监听本机。开启后局域网内任何设备都能直接使用该端口（没有认证）；面板会自动拦截来自外网(WAN)的访问。"
                >
                  <Toggle v-model="draft.mixed_allow_lan" label="允许局域网使用混合代理端口" />
                </SettingRow>
                <p v-if="draft.mixed_allow_lan" class="mt-3 flex items-start gap-2 rounded-lg bg-warn/10 px-3 py-2 text-[0.8rem] text-warn">
                  <Icon name="alert" class="mt-0.5" />
                  该端口没有密码保护，请确认你的局域网是可信的。
                </p>
              </div>
            </div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="zap" class="text-warn" /> 订阅与测速</h3></div>
            <div class="card-body grid gap-4 sm:grid-cols-2">
              <div>
                <label class="field-label" for="s-mode">订阅拉取方式（防死锁）</label>
                <select id="s-mode" v-model="draft.sub_fetch_mode" class="input">
                  <option value="proxy_then_direct">代理优先，失败自动回退直连</option>
                  <option value="direct_then_proxy">直连优先，失败自动走代理</option>
                  <option value="direct_only">仅直连拉取</option>
                  <option value="proxy_only">仅走代理拉取</option>
                </select>
              </div>
              <div>
                <label class="field-label" for="s-ua">订阅请求 User-Agent</label>
                <input id="s-ua" v-model="draft.sub_user_agent" class="input font-mono" spellcheck="false" />
              </div>
              <div class="sm:col-span-2">
                <label class="field-label" for="s-url">真延迟测速地址（经节点访问，期望返回 HTTP 204）</label>
                <input id="s-url" v-model="draft.speedtest_url" list="sx-speed-urls" class="input font-mono" :placeholder="DEFAULT_SPEEDTEST_URL" spellcheck="false" />
                <datalist id="sx-speed-urls">
                  <option v-for="u in SPEEDTEST_URL_PRESETS" :key="u" :value="u" />
                </datalist>
              </div>
              <div>
                <label class="field-label" for="s-conc">测速并发数（1–32）</label>
                <input id="s-conc" v-model.number="draft.speedtest_concurrency" type="number" min="1" max="32" class="input font-mono" />
                <p class="field-hint">路由器 CPU 较弱，默认 6。并发过高会互相抢 CPU，使延迟虚高甚至误判超时。</p>
              </div>
              <div>
                <label class="field-label" for="s-to">单节点超时（3–30 秒）</label>
                <input id="s-to" v-model.number="draft.speedtest_timeout_secs" type="number" min="3" max="30" class="input font-mono" />
                <p class="field-hint">超过该时间仍无响应判定失败，默认 8 秒；线路较慢可适当调大。</p>
              </div>
            </div>
          </section>
        </div>

        <!-- 右列：界面 / 核心 / 安全 / 系统 -->
        <div class="space-y-6">
          <section class="card">
            <div class="card-head">
              <h3 class="card-title"><Icon name="monitor" class="text-violet" /> 界面</h3>
              <span class="text-[0.75rem] text-fg-subtle">仅保存在当前浏览器</span>
            </div>
            <div class="card-body divide-y divide-line">
              <SettingRow title="主题">
                <Segmented v-model="prefs.theme" :options="[...THEMES]" />
              </SettingRow>
              <SettingRow title="表格行距" desc="节点很多时选「紧凑」可以一屏看到更多。">
                <Segmented v-model="prefs.density" :options="[...DENSITIES]" />
              </SettingRow>
              <SettingRow title="界面缩放" desc="在「随屏幕宽度自动放大」的基础上再微调：大屏觉得字小就往右拖。">
                <div class="flex w-64 items-center gap-3">
                  <input v-model.number="prefs.scale" type="range" min="0.8" max="1.6" step="0.05" class="min-w-0 flex-1" aria-label="界面缩放" />
                  <span class="w-12 text-right font-mono text-sm tabular-nums">{{ scalePct }}%</span>
                  <button type="button" class="btn btn-ghost btn-sm" :disabled="prefs.scale === 1" @click="prefs.scale = 1">重置</button>
                </div>
              </SettingRow>
            </div>
          </section>

          <section class="card">
            <div class="card-head">
              <h3 class="card-title"><Icon name="cpu" class="text-accent" /> 核心与分流数据库</h3>
              <span class="badge" :class="app.hasGeo ? 'bg-ok/15 text-ok' : 'bg-warn/15 text-warn'">
                {{ app.hasGeo ? '分流库已就绪' : '分流库未上传' }}
              </span>
            </div>
            <div class="card-body space-y-4">
              <p class="text-[0.82rem] leading-relaxed text-fg-muted">
                路由器访问不了 GitHub 时，可在电脑上下载好 <code>xray</code>、<code>geoip.dat</code>、<code>geosite.dat</code> 后在这里上传。
                文件只存放在内存盘 <code>/tmp</code>，上传后立即校验。
              </p>
              <ul class="space-y-2.5">
                <li
                  v-for="s in SLOTS"
                  :key="s.key"
                  class="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-line bg-surface-2 px-4 py-3"
                >
                  <div class="min-w-0 flex-1">
                    <div class="text-sm font-medium">{{ s.label }}</div>
                    <p v-if="!picked[s.key]" class="text-[0.76rem] text-fg-subtle">{{ s.hint }}</p>
                    <p v-else class="truncate text-[0.78rem] text-accent">
                      {{ picked[s.key]?.name }} · {{ formatBytes(picked[s.key]?.size ?? 0) }}
                    </p>
                  </div>
                  <label class="btn btn-sm cursor-pointer">
                    <input
                      :ref="(el) => (fileEls[s.key] = el as HTMLInputElement | null)"
                      type="file"
                      class="sr-only"
                      @change="onPick(s.key, $event)"
                    />
                    <Icon name="file" /> {{ picked[s.key] ? '重新选择' : '选择文件' }}
                  </label>
                </li>
              </ul>
              <div
                v-if="needsRestart"
                class="flex flex-wrap items-center gap-3 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-sm text-warn"
              >
                <Icon name="alert" />
                <span class="min-w-0 flex-1">新核心已上传，但正在运行的仍是旧版本，重载后才会生效。</span>
                <button type="button" class="btn btn-sm" :disabled="!!app.busy" @click="reloadNow"><Icon name="refresh" /> 立即重载</button>
              </div>
              <div class="flex justify-end">
                <button type="button" class="btn btn-primary" :disabled="!pickedCount || uploading" @click="upload">
                  <Icon v-if="uploading" name="loader" spin /><Icon v-else name="upload" />
                  {{ uploading ? '正在上传并校验…' : `上传${pickedCount ? `（${pickedCount} 个文件）` : ''}` }}
                </button>
              </div>
            </div>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="lock" class="text-bad" /> 账号安全</h3></div>
            <form class="card-body space-y-4" @submit.prevent="submitPw">
              <div class="grid gap-4 sm:grid-cols-3">
                <div>
                  <label class="field-label" for="pw-old">当前密码</label>
                  <input id="pw-old" v-model="pw.old" type="password" class="input" autocomplete="current-password" />
                </div>
                <div>
                  <label class="field-label" for="pw-new">新密码（≥ 6 位）</label>
                  <input id="pw-new" v-model="pw.next" type="password" class="input" :class="pwShort ? '!border-bad' : ''" autocomplete="new-password" />
                </div>
                <div>
                  <label class="field-label" for="pw-cf">确认新密码</label>
                  <input id="pw-cf" v-model="pw.confirm" type="password" class="input" :class="pwMismatch ? '!border-bad' : ''" autocomplete="new-password" />
                </div>
              </div>
              <p v-if="pwShort" class="field-hint !mt-0 !text-bad">新密码至少需要 6 位</p>
              <p v-else-if="pwMismatch" class="field-hint !mt-0 !text-bad">两次输入的新密码不一致</p>
              <div class="flex flex-wrap items-center justify-between gap-3">
                <button type="button" class="btn btn-ghost" @click="logout()"><Icon name="logout" /> 退出登录</button>
                <button type="submit" class="btn" :disabled="!pwOk">
                  <Icon v-if="pwBusy" name="loader" spin /> 修改密码
                </button>
              </div>
            </form>
          </section>

          <section class="card">
            <div class="card-head"><h3 class="card-title"><Icon name="info" class="text-fg-subtle" /> 系统信息</h3></div>
            <dl class="card-body grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
              <template v-for="[k, v] in sysRows" :key="k">
                <dt class="text-fg-subtle">{{ k }}</dt>
                <dd class="min-w-0 font-mono text-[0.82rem] break-all">{{ v }}</dd>
              </template>
            </dl>
          </section>
        </div>
      </div>
    </div>

    <!-- 未保存修改的悬浮保存栏 -->
    <Transition name="page">
      <div v-if="dirty" class="pointer-events-none sticky bottom-0 z-20 flex justify-center px-4 pb-5 sm:px-8">
        <div
          class="pointer-events-auto flex w-full max-w-3xl items-center gap-4 rounded-2xl border border-line-strong bg-surface px-5 py-3.5 shadow-[var(--shadow-pop)]"
        >
          <Icon name="alert" class="text-warn" />
          <p class="min-w-0 flex-1 text-sm">
            <template v-if="hasError"><span class="text-bad">有设置项不合法，请先修正</span></template>
            <template v-else>有尚未保存的修改<span class="text-fg-subtle">（保存后{{ app.config?.proxy_enabled ? '会重载代理使其生效' : '开启代理时生效' }}）</span></template>
          </p>
          <button type="button" class="btn" :disabled="saving" @click="revert">还原</button>
          <button type="button" class="btn btn-primary" :disabled="hasError || saving" @click="save">
            <Icon v-if="saving" name="loader" spin /> 保存并应用
          </button>
        </div>
      </div>
    </Transition>
  </div>
</template>
