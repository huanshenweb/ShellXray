<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { errMsg } from '../lib/api'
import { app } from '../stores/app'
import { editor, fetchCertFingerprint, saveNode } from '../stores/nodes'
import { notify } from '../stores/ui'
import type { CertInfo, ProxyNode } from '../types'
import Icon from './Icon.vue'
import Modal from './Modal.vue'
import Toggle from './Toggle.vue'

const PROTOCOLS = [
  { value: 'ssveil', label: 'SS-Veil（影幕抗检测协议）' },
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
  { value: 'hysteria2', label: 'Hysteria2' },
]
const SSV_MODES = [
  { v: 'shadow', l: '无域名借站模式（Mode B · 裸 IP 免域名免证书）' },
  { v: 'web', l: '自有域名真站模式（Mode A · 支持 H2+H3 双栈）' },
  { v: 'cdn', l: '七层 CDN 中转模式（自动开启内层 BLAKE3-AEAD）' },
]
const SSV_SHAPINGS = [
  { v: 'balanced', l: '三阶段均衡（消除 TLS-in-TLS 指纹 + 稳态满速）' },
  { v: 'stealth', l: '高强拟态掩护（增强分片抖动与 CHAFF 掩护帧）' },
  { v: 'lowlat', l: '低延迟优先（0ms 零缓冲等待，适合竞技游戏）' },
]
const SSV_ALPNS = [
  { v: 'h2', l: 'H2-TCP（TLS 1.3 单栈高兼容）' },
  { v: 'h2,h3', l: 'H2-TCP + H3-QUIC（双栈竞速与自动熔断）' },
  { v: 'h3', l: '仅 H3-QUIC（原生 UDP Datagram）' },
]
const NETWORKS = ['tcp', 'ws', 'grpc', 'xhttp', 'httpupgrade']
const FINGERPRINTS = ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized']
const VMESS_CIPHERS = ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero']
const SS_CIPHERS = [
  'aes-256-gcm',
  'aes-128-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
]
const FLOWS = [
  { v: '', l: '无' },
  { v: 'xtls-rprx-vision', l: 'xtls-rprx-vision（推荐）' },
  { v: 'xtls-rprx-vision-udp443', l: 'xtls-rprx-vision-udp443' },
]
const XHTTP_MODES = ['auto', 'packet-up', 'stream-up', 'stream-one']

interface Form {
  name: string
  protocol: string
  address: string
  port: number | string
  credential: string
  cipher: string
  flow: string
  vless_encryption: string
  network: string
  security: string
  sni: string
  fingerprint: string
  alpn: string
  allow_insecure: boolean
  tls_pcs: string
  tls_vcn: string
  tls_ech: string
  reality_pbk: string
  reality_sid: string
  reality_spx: string
  reality_pqv: string
  host: string
  path: string
  service_name: string
  xhttp_mode: string
  xhttpExtra: string
  obfs: string
  obfs_password: string
  ssv_mode: string
  ssv_shaping: string
  ssv_crypto: string
  fragment: boolean
  rawText: string
}

function blank(): Form {
  return {
    name: '',
    protocol: 'vless',
    address: '',
    port: 443,
    credential: '',
    cipher: '',
    flow: '',
    vless_encryption: 'none',
    network: 'tcp',
    security: 'tls',
    sni: '',
    fingerprint: 'chrome',
    alpn: '',
    allow_insecure: false,
    tls_pcs: '',
    tls_vcn: '',
    tls_ech: '',
    reality_pbk: '',
    reality_sid: '',
    reality_spx: '',
    reality_pqv: '',
    host: '',
    path: '',
    service_name: '',
    xhttp_mode: 'auto',
    xhttpExtra: '',
    obfs: '',
    obfs_password: '',
    ssv_mode: 'shadow',
    ssv_shaping: 'balanced',
    ssv_crypto: '',
    fragment: false,
    rawText: '',
  }
}

function fromNode(n: ProxyNode): Form {
  return {
    name: n.name,
    protocol: n.protocol,
    address: n.address,
    port: n.port,
    credential: n.credential || '',
    cipher: n.cipher || '',
    flow: n.flow || '',
    vless_encryption: n.vless_encryption || 'none',
    network: n.network || 'tcp',
    security: n.security || 'none',
    sni: n.sni || '',
    fingerprint: n.fingerprint || 'chrome',
    alpn: n.alpn || '',
    allow_insecure: !!n.allow_insecure,
    tls_pcs: n.tls_pcs || '',
    tls_vcn: n.tls_vcn || '',
    tls_ech: n.tls_ech || '',
    reality_pbk: n.reality_pbk || '',
    reality_sid: n.reality_sid || '',
    reality_spx: n.reality_spx || '',
    reality_pqv: n.reality_pqv || '',
    host: n.host || '',
    path: n.path || '',
    service_name: n.service_name || '',
    xhttp_mode: n.xhttp_mode || 'auto',
    xhttpExtra: n.xhttp_extra ? JSON.stringify(n.xhttp_extra, null, 2) : '',
    obfs: n.obfs || '',
    obfs_password: n.obfs_password || '',
    ssv_mode: n.ssv_mode || (n.sni && n.sni !== n.address ? 'shadow' : 'web'),
    ssv_shaping: n.ssv_shaping || 'balanced',
    ssv_crypto: n.ssv_crypto || '',
    fragment: !!n.fragment,
    rawText: n.raw_outbound ? JSON.stringify(n.raw_outbound, null, 2) : '',
  }
}

const form = reactive<Form>(blank())
const submitted = ref(false)
const saving = ref(false)
const fetching = ref(false)
const certInfo = ref<CertInfo | null>(null)

/** 自定义 JSON 节点：整个出站由 JSON 决定，结构化表单不适用 */
const hasRaw = computed(() => !!editor.node?.raw_outbound)
const isEdit = computed(() => !!editor.node)
const isHy2 = computed(() => form.protocol === 'hysteria2')
const isSsv = computed(() => form.protocol === 'ssveil')
const isSS = computed(() => form.protocol === 'shadowsocks')
const isVless = computed(() => form.protocol === 'vless')
const isVmess = computed(() => form.protocol === 'vmess')
const tlsLike = computed(() => !isSsv.value && (isHy2.value || form.security === 'tls'))
const realityLike = computed(() => !isSsv.value && !isHy2.value && form.security === 'reality')
const fragmentOk = computed(() => !isSsv.value && !isHy2.value && (form.security === 'tls' || form.security === 'reality'))

const networkOptions = computed(() => (NETWORKS.includes(form.network) ? NETWORKS : [...NETWORKS, form.network]))
const protocolOptions = computed(() =>
  PROTOCOLS.some((p) => p.value === form.protocol)
    ? PROTOCOLS
    : [...PROTOCOLS, { value: form.protocol, label: form.protocol }],
)
const ssCiphers = computed(() => (form.cipher && !SS_CIPHERS.includes(form.cipher) ? [form.cipher, ...SS_CIPHERS] : SS_CIPHERS))
const vmessCiphers = computed(() => (form.cipher && !VMESS_CIPHERS.includes(form.cipher) ? [form.cipher, ...VMESS_CIPHERS] : VMESS_CIPHERS))

const sourceSub = computed(() => {
  const n = editor.node
  if (!n?.sub_id) return ''
  return app.config?.subscriptions.find((s) => s.id === n.sub_id)?.name || '订阅'
})

watch(
  () => editor.open,
  (open) => {
    if (!open) return
    Object.assign(form, editor.node ? fromNode(editor.node) : blank())
    submitted.value = false
    saving.value = false
    certInfo.value = null
  },
  { immediate: true },
)

function onProtocolChange() {
  // 切换协议时给出该协议的合理默认值(不动用户已经填好的通用字段)
  switch (form.protocol) {
    case 'ssveil':
      form.network = 'tcp'
      form.security = 'tls'
      if (!form.ssv_mode) form.ssv_mode = 'shadow'
      if (!form.ssv_shaping) form.ssv_shaping = 'balanced'
      if (!form.alpn) form.alpn = form.ssv_mode === 'web' ? 'h2,h3' : 'h2'
      if (!form.fingerprint) form.fingerprint = 'chrome'
      break
    case 'hysteria2':
      form.network = 'quic'
      form.security = 'tls'
      if (!form.alpn) form.alpn = 'h3'
      break
    case 'shadowsocks':
      if (!SS_CIPHERS.includes(form.cipher)) form.cipher = 'aes-256-gcm'
      form.security = 'none'
      form.network = 'tcp'
      break
    case 'vmess':
      if (!VMESS_CIPHERS.includes(form.cipher)) form.cipher = 'auto'
      if (form.network === 'quic') form.network = 'tcp'
      break
    case 'vless':
    case 'trojan':
      if (form.network === 'quic') form.network = 'tcp'
      if (form.security === 'none') form.security = 'tls'
      break
  }
}

function generateSsvKey() {
  const bytes = new Uint8Array(32)
  window.crypto.getRandomValues(bytes)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  form.credential = btoa(bin)
  notify('已生成 32 字节高熵 Base64 密钥 (iPSK)')
}

function credLabel() {
  switch (form.protocol) {
    case 'ssveil':
      return '预共享对称密钥（32 字节 Base64 iPSK 或 iPSK:uPSK）'
    case 'vless':
    case 'vmess':
      return '用户 ID（UUID）'
    case 'hysteria2':
      return '认证密码'
    default:
      return '密码'
  }
}

// ───────── 校验 ─────────
function parseJsonObject(text: string): { ok: true; value: Record<string, unknown> | null } | { ok: false; msg: string } {
  const t = text.trim()
  if (!t) return { ok: true, value: null }
  try {
    const v = JSON.parse(t)
    if (v === null || typeof v !== 'object' || Array.isArray(v)) return { ok: false, msg: '必须是 JSON 对象（{ ... }）' }
    return { ok: true, value: v as Record<string, unknown> }
  } catch (e) {
    return { ok: false, msg: `JSON 格式不正确：${errMsg(e)}` }
  }
}

const errors = computed<Record<string, string>>(() => {
  const e: Record<string, string> = {}
  if (hasRaw.value) {
    const r = parseJsonObject(form.rawText)
    if (!r.ok) e.rawText = r.msg
    else if (!r.value) e.rawText = '出站 JSON 不能为空'
    return e
  }
  if (!form.address.trim()) e.address = '请填写服务器地址'
  const port = Number(form.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) e.port = '端口范围 1–65535'
  if (!form.credential.trim())
    e.credential = isSsv.value
      ? '请填写 32 字节 Base64 iPSK 密钥'
      : isHy2.value || form.protocol === 'trojan' || isSS.value
        ? '请填写密码'
        : '请填写用户 ID'
  if (isSsv.value && form.ssv_mode === 'shadow' && !form.sni.trim()) {
    e.sni = '无域名借站模式(Mode B)必须填写借用源站 SNI 域名（如 www.microsoft.com）'
  }
  if (realityLike.value) {
    if (!form.reality_pbk.trim()) e.reality_pbk = 'REALITY 需要服务器的 Public Key'
    const sid = form.reality_sid.trim()
    if (sid && (!/^[0-9a-fA-F]*$/.test(sid) || sid.length % 2 !== 0 || sid.length > 16)) {
      e.reality_sid = 'Short ID 必须是长度为偶数、最长 16 位的十六进制'
    }
  }
  if (form.network === 'xhttp' && form.xhttpExtra.trim()) {
    const r = parseJsonObject(form.xhttpExtra)
    if (!r.ok) e.xhttpExtra = r.msg
  }
  return e
})
const err = (k: string) => (submitted.value ? errors.value[k] || '' : '')

function buildNode(): ProxyNode {
  const base = editor.node
  const f = form
  const port = Number(f.port)
  const vless = f.protocol === 'vless'
  const hy2 = f.protocol === 'hysteria2'
  const ssv = f.protocol === 'ssveil'
  const tls = ssv || hy2 || f.security === 'tls'
  const reality = !ssv && !hy2 && f.security === 'reality'
  let raw_outbound = base?.raw_outbound ?? null
  if (hasRaw.value) {
    const r = parseJsonObject(f.rawText)
    raw_outbound = r.ok ? r.value : raw_outbound
  }
  let xhttp_extra: Record<string, unknown> | null = null
  if (!ssv && !hy2 && f.network === 'xhttp') {
    const r = parseJsonObject(f.xhttpExtra)
    xhttp_extra = r.ok ? r.value : null
  }
  const address = f.address.trim()
  return {
    ...(base ?? {}),
    id: base?.id ?? '',
    sub_id: base?.sub_id ?? null,
    name: f.name.trim() || `${address}:${port}`,
    protocol: f.protocol,
    address,
    port,
    credential: f.credential.trim(),
    cipher: f.protocol === 'vmess' || f.protocol === 'shadowsocks' ? f.cipher : '',
    flow: vless ? f.flow : '',
    vless_encryption: vless ? f.vless_encryption.trim() || 'none' : '',
    network: hy2 ? 'quic' : ssv ? 'tcp' : f.network,
    security: hy2 || ssv ? 'tls' : f.security,
    sni: f.sni.trim(),
    fingerprint: f.fingerprint,
    alpn: tls ? f.alpn.trim() : '',
    allow_insecure: f.allow_insecure,
    tls_pcs: tls ? f.tls_pcs.trim() : '',
    tls_vcn: tls ? f.tls_vcn.trim() : '',
    tls_ech: tls ? f.tls_ech.trim() : '',
    reality_pbk: reality ? f.reality_pbk.trim() : '',
    reality_sid: reality ? f.reality_sid.trim() : '',
    reality_spx: reality ? f.reality_spx.trim() : '',
    reality_pqv: reality ? f.reality_pqv.trim() : '',
    host: hy2 || ssv ? '' : f.host.trim(),
    path: hy2 || ssv ? '' : f.path.trim(),
    service_name: !hy2 && !ssv && f.network === 'grpc' ? f.service_name.trim() : '',
    xhttp_mode: !hy2 && !ssv && f.network === 'xhttp' ? f.xhttp_mode : '',
    xhttp_extra,
    obfs: hy2 ? f.obfs.trim() : '',
    obfs_password: hy2 ? f.obfs_password : '',
    ssv_mode: ssv ? f.ssv_mode || 'shadow' : '',
    ssv_shaping: ssv ? f.ssv_shaping || 'balanced' : '',
    ssv_crypto: ssv ? f.ssv_crypto.trim() : '',
    fragment: fragmentOk.value ? f.fragment : false,
    // 分享链接要按编辑后的参数重新生成，旧的原始链接不再准确
    raw_uri: null,
    raw_outbound,
  } as ProxyNode
}

async function save() {
  submitted.value = true
  const keys = Object.keys(errors.value)
  if (keys.length) {
    notify(errors.value[keys[0]], 'err')
    return
  }
  saving.value = true
  try {
    await saveNode(buildNode())
  } finally {
    saving.value = false
  }
}

async function fetchCert() {
  if (!form.address.trim()) {
    notify('请先填写服务器地址', 'err')
    return
  }
  fetching.value = true
  try {
    const info = await fetchCertFingerprint(
      form.address.trim(),
      Number(form.port) || 443,
      form.sni.trim(),
      form.protocol,
      form.obfs,
      form.obfs_password,
    )
    form.tls_pcs = info.sha256
    certInfo.value = info
    notify(`已抓取证书指纹${info.tls_version ? `（${info.tls_version}）` : ''}`)
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    fetching.value = false
  }
}

const sectionTitle = 'mb-3 text-[0.72rem] font-semibold tracking-wider text-fg-subtle uppercase'
</script>

<template>
  <Modal
    :open="editor.open"
    :title="isEdit ? '编辑节点' : '添加节点'"
    :subtitle="isEdit ? editor.node?.name : '手动填写节点参数；启用该节点时会先用 Xray 做配置预检，预检失败不会影响当前运行的节点'"
    width="lg"
    @close="editor.open = false"
  >
    <form class="space-y-7" @submit.prevent="save">
      <!-- 自定义 JSON 节点 -->
      <template v-if="hasRaw">
        <section>
          <h3 :class="sectionTitle">基本信息</h3>
          <label class="field-label" for="ne-name">名称</label>
          <input id="ne-name" v-model="form.name" class="input" />
        </section>
        <section>
          <h3 :class="sectionTitle">Xray 出站 JSON</h3>
          <textarea
            v-model="form.rawText"
            class="input h-72 font-mono text-[0.8rem]"
            :class="err('rawText') ? '!border-bad' : ''"
            spellcheck="false"
          ></textarea>
          <p v-if="err('rawText')" class="field-hint !text-bad">{{ err('rawText') }}</p>
          <p v-else class="field-hint">
            这是一个自定义出站，整个连接参数由上面的 JSON 决定；保存时 <code>tag</code> 与防回环 <code>mark</code> 会由面板自动注入。
          </p>
        </section>
      </template>

      <template v-else>
        <section>
          <h3 :class="sectionTitle">基本信息</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div class="sm:col-span-2">
              <label class="field-label" for="ne-name">名称</label>
              <input id="ne-name" v-model="form.name" class="input" placeholder="留空则使用「地址:端口」" />
            </div>
            <div>
              <label class="field-label" for="ne-proto">协议</label>
              <select id="ne-proto" v-model="form.protocol" class="input" @change="onProtocolChange">
                <option v-for="p in protocolOptions" :key="p.value" :value="p.value">{{ p.label }}</option>
              </select>
            </div>
            <div class="grid grid-cols-[1fr_7rem] gap-3">
              <div>
                <label class="field-label" for="ne-addr">服务器地址</label>
                <input
                  id="ne-addr"
                  v-model="form.address"
                  class="input font-mono"
                  :class="err('address') ? '!border-bad' : ''"
                  placeholder="example.com 或 IP"
                  spellcheck="false"
                />
                <p v-if="err('address')" class="field-hint !text-bad">{{ err('address') }}</p>
              </div>
              <div>
                <label class="field-label" for="ne-port">端口</label>
                <input
                  id="ne-port"
                  v-model.number="form.port"
                  type="number"
                  min="1"
                  max="65535"
                  class="input font-mono"
                  :class="err('port') ? '!border-bad' : ''"
                />
                <p v-if="err('port')" class="field-hint !text-bad">{{ err('port') }}</p>
              </div>
            </div>
          </div>
        </section>

        <section>
          <h3 :class="sectionTitle">认证</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div class="sm:col-span-2">
              <label class="field-label" for="ne-cred">{{ credLabel() }}</label>
              <div class="flex gap-2">
                <input
                  id="ne-cred"
                  v-model="form.credential"
                  class="input font-mono"
                  :class="err('credential') ? '!border-bad' : ''"
                  :placeholder="isSsv ? '44 位 Base64 密钥，或点击右侧一键生成' : ''"
                  autocomplete="off"
                  spellcheck="false"
                />
                <button v-if="isSsv" type="button" class="btn shrink-0" @click="generateSsvKey">
                  随机生成密钥
                </button>
              </div>
              <p v-if="err('credential')" class="field-hint !text-bad">{{ err('credential') }}</p>
            </div>
            <div v-if="isVless">
              <label class="field-label" for="ne-flow">Flow</label>
              <select id="ne-flow" v-model="form.flow" class="input">
                <option v-for="f in FLOWS" :key="f.v" :value="f.v">{{ f.l }}</option>
              </select>
              <p class="field-hint">仅适用于 TCP + TLS / REALITY。</p>
            </div>
            <div v-if="isVless">
              <label class="field-label" for="ne-enc">VLESS Encryption</label>
              <input id="ne-enc" v-model="form.vless_encryption" class="input font-mono" placeholder="none" spellcheck="false" />
            </div>
            <div v-if="isVmess">
              <label class="field-label" for="ne-vmc">加密方式</label>
              <select id="ne-vmc" v-model="form.cipher" class="input">
                <option v-for="c in vmessCiphers" :key="c" :value="c">{{ c }}</option>
              </select>
            </div>
            <div v-if="isSS">
              <label class="field-label" for="ne-ssc">加密方式</label>
              <select id="ne-ssc" v-model="form.cipher" class="input">
                <option v-for="c in ssCiphers" :key="c" :value="c">{{ c }}</option>
              </select>
            </div>
          </div>
        </section>

        <section v-if="isSsv">
          <h3 :class="sectionTitle">SS-Veil 拟态与抗流量分析参数</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div class="sm:col-span-2">
              <label class="field-label" for="ne-ssv-mode">拟态部署模式</label>
              <select
                id="ne-ssv-mode"
                v-model="form.ssv_mode"
                class="input"
                @change="form.alpn = form.ssv_mode === 'web' ? 'h2,h3' : 'h2'"
              >
                <option v-for="m in SSV_MODES" :key="m.v" :value="m.v">{{ m.l }}</option>
              </select>
            </div>
            <div>
              <label class="field-label" for="ne-ssv-sni">
                {{ form.ssv_mode === 'shadow' ? '借用源站 SNI（必填）' : 'SNI 域名' }}
              </label>
              <input
                id="ne-ssv-sni"
                v-model="form.sni"
                class="input font-mono"
                :class="err('sni') ? '!border-bad' : ''"
                :placeholder="form.ssv_mode === 'shadow' ? '如 www.microsoft.com' : '留空则使用服务器域名'"
                spellcheck="false"
              />
              <p v-if="err('sni')" class="field-hint !text-bad">{{ err('sni') }}</p>
            </div>
            <div>
              <label class="field-label" for="ne-ssv-fp">浏览器 uTLS 指纹</label>
              <select id="ne-ssv-fp" v-model="form.fingerprint" class="input">
                <option v-for="f in ['chrome', 'firefox', 'safari', 'random']" :key="f" :value="f">{{ f }}</option>
              </select>
            </div>
            <div>
              <label class="field-label" for="ne-ssv-alpn">承载传输引擎</label>
              <select id="ne-ssv-alpn" v-model="form.alpn" class="input">
                <option v-for="a in SSV_ALPNS" :key="a.v" :value="a.v">{{ a.l }}</option>
              </select>
            </div>
            <div>
              <label class="field-label" for="ne-ssv-shp">流量塑形策略</label>
              <select id="ne-ssv-shp" v-model="form.ssv_shaping" class="input">
                <option v-for="s in SSV_SHAPINGS" :key="s.v" :value="s.v">{{ s.l }}</option>
              </select>
            </div>
            <div v-if="form.ssv_mode !== 'shadow'" class="sm:col-span-2">
              <label class="field-label" for="ne-ssv-pcs">证书指纹固定 SHA256（可选，自签证书时填写）</label>
              <div class="flex gap-2">
                <input id="ne-ssv-pcs" v-model="form.tls_pcs" class="input font-mono" placeholder="权威 CA 证书留空即可" spellcheck="false" />
                <button type="button" class="btn shrink-0" :disabled="fetching" @click="fetchCert">
                  <Icon :name="fetching ? 'loader' : 'download'" :spin="fetching" /> 获取证书指纹
                </button>
              </div>
            </div>
          </div>
        </section>

        <section v-if="!isHy2 && !isSsv">
          <h3 :class="sectionTitle">传输</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label class="field-label" for="ne-net">传输协议</label>
              <select id="ne-net" v-model="form.network" class="input">
                <option v-for="n in networkOptions" :key="n" :value="n">{{ n }}</option>
              </select>
            </div>
            <div v-if="form.network === 'xhttp'">
              <label class="field-label" for="ne-xm">XHTTP 模式</label>
              <select id="ne-xm" v-model="form.xhttp_mode" class="input">
                <option v-for="m in XHTTP_MODES" :key="m" :value="m">{{ m }}</option>
              </select>
            </div>
            <template v-if="['ws', 'httpupgrade', 'xhttp'].includes(form.network)">
              <div>
                <label class="field-label" for="ne-host">Host</label>
                <input id="ne-host" v-model="form.host" class="input font-mono" spellcheck="false" />
              </div>
              <div>
                <label class="field-label" for="ne-path">Path</label>
                <input id="ne-path" v-model="form.path" class="input font-mono" placeholder="/" spellcheck="false" />
              </div>
            </template>
            <template v-if="form.network === 'grpc'">
              <div>
                <label class="field-label" for="ne-svc">ServiceName</label>
                <input id="ne-svc" v-model="form.service_name" class="input font-mono" spellcheck="false" />
              </div>
              <div>
                <label class="field-label" for="ne-auth">Authority</label>
                <input id="ne-auth" v-model="form.host" class="input font-mono" spellcheck="false" />
              </div>
            </template>
            <div v-if="form.network === 'xhttp'" class="sm:col-span-2">
              <label class="field-label" for="ne-xe">XHTTP Extra（JSON，可选）</label>
              <textarea
                id="ne-xe"
                v-model="form.xhttpExtra"
                class="input h-24 font-mono text-[0.8rem]"
                :class="err('xhttpExtra') ? '!border-bad' : ''"
                placeholder='{"xPaddingBytes":"100-1000"}'
                spellcheck="false"
              ></textarea>
              <p v-if="err('xhttpExtra')" class="field-hint !text-bad">{{ err('xhttpExtra') }}</p>
            </div>
          </div>
        </section>

        <section v-if="!isHy2 && !isSsv">
          <h3 :class="sectionTitle">安全</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label class="field-label" for="ne-sec">传输层安全</label>
              <select id="ne-sec" v-model="form.security" class="input">
                <option value="none">无（明文）</option>
                <option value="tls">TLS</option>
                <option value="reality">REALITY</option>
              </select>
            </div>
          </div>
        </section>

        <section v-if="tlsLike || realityLike">
          <h3 :class="sectionTitle">{{ isHy2 ? 'TLS（QUIC）' : realityLike ? 'REALITY' : 'TLS' }}</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label class="field-label" for="ne-sni">SNI（服务器名称）</label>
              <input id="ne-sni" v-model="form.sni" class="input font-mono" placeholder="留空则使用服务器地址" spellcheck="false" />
            </div>
            <div v-if="!isHy2">
              <label class="field-label" for="ne-fp">uTLS 指纹</label>
              <select id="ne-fp" v-model="form.fingerprint" class="input">
                <option v-for="f in FINGERPRINTS" :key="f" :value="f">{{ f }}</option>
              </select>
            </div>
            <div v-if="tlsLike">
              <label class="field-label" for="ne-alpn">ALPN</label>
              <input id="ne-alpn" v-model="form.alpn" class="input font-mono" :placeholder="isHy2 ? 'h3' : 'h2,http/1.1'" spellcheck="false" />
            </div>

            <template v-if="realityLike">
              <div class="sm:col-span-2">
                <label class="field-label" for="ne-pbk">Public Key</label>
                <input
                  id="ne-pbk"
                  v-model="form.reality_pbk"
                  class="input font-mono"
                  :class="err('reality_pbk') ? '!border-bad' : ''"
                  spellcheck="false"
                />
                <p v-if="err('reality_pbk')" class="field-hint !text-bad">{{ err('reality_pbk') }}</p>
              </div>
              <div>
                <label class="field-label" for="ne-sid">Short ID</label>
                <input
                  id="ne-sid"
                  v-model="form.reality_sid"
                  class="input font-mono"
                  :class="err('reality_sid') ? '!border-bad' : ''"
                  spellcheck="false"
                />
                <p v-if="err('reality_sid')" class="field-hint !text-bad">{{ err('reality_sid') }}</p>
              </div>
              <div>
                <label class="field-label" for="ne-spx">SpiderX</label>
                <input id="ne-spx" v-model="form.reality_spx" class="input font-mono" placeholder="/" spellcheck="false" />
              </div>
              <div class="sm:col-span-2">
                <label class="field-label" for="ne-pqv">ML-DSA-65 公钥（可选）</label>
                <input id="ne-pqv" v-model="form.reality_pqv" class="input font-mono" spellcheck="false" />
              </div>
            </template>

            <template v-if="tlsLike">
              <div class="sm:col-span-2">
                <label class="field-label" for="ne-pcs">证书指纹固定（SHA256）</label>
                <div class="flex gap-2">
                  <input id="ne-pcs" v-model="form.tls_pcs" class="input font-mono" placeholder="可选；多个指纹用逗号分隔" spellcheck="false" />
                  <button type="button" class="btn shrink-0" :disabled="fetching" @click="fetchCert">
                    <Icon :name="fetching ? 'loader' : 'download'" :spin="fetching" /> 获取证书指纹
                  </button>
                </div>
                <p class="field-hint">
                  Xray 26+ 已移除「跳过证书验证」。服务器使用自签证书时，请固定证书指纹；上方按钮会连接服务器抓取当前证书——
                  它会信任抓取时看到的证书，请确保当前网络可信。
                </p>
                <p v-if="certInfo" class="field-hint !text-ok">
                  已抓取：<span class="font-mono">{{ certInfo.sha256 }}</span>
                  <template v-if="certInfo.domains"> · 域名 {{ certInfo.domains }}</template>
                  <template v-if="certInfo.tls_version"> · {{ certInfo.tls_version }}</template>
                </p>
              </div>
              <div>
                <label class="field-label" for="ne-vcn">校验证书域名（可选）</label>
                <input id="ne-vcn" v-model="form.tls_vcn" class="input font-mono" spellcheck="false" />
              </div>
              <div>
                <label class="field-label" for="ne-ech">ECH 配置（可选）</label>
                <input id="ne-ech" v-model="form.tls_ech" class="input font-mono" spellcheck="false" />
              </div>
            </template>
          </div>
        </section>

        <section v-if="isHy2">
          <h3 :class="sectionTitle">混淆（Salamander）</h3>
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label class="field-label" for="ne-obfs">混淆类型</label>
              <select id="ne-obfs" v-model="form.obfs" class="input">
                <option value="">不使用</option>
                <option value="salamander">salamander</option>
              </select>
            </div>
            <div v-if="form.obfs">
              <label class="field-label" for="ne-obp">混淆密码</label>
              <input id="ne-obp" v-model="form.obfs_password" class="input font-mono" autocomplete="off" spellcheck="false" />
            </div>
          </div>
        </section>

        <section v-if="fragmentOk">
          <h3 :class="sectionTitle">高级</h3>
          <div class="flex items-start justify-between gap-6 rounded-xl border border-line bg-surface-2 p-4">
            <div>
              <div class="text-sm font-medium">TLS 握手分片</div>
              <p class="mt-1 text-[0.8rem] leading-relaxed text-fg-subtle">
                把 ClientHello 切成小片发送，用于对抗基于 SNI 的阻断。会增加少量握手延迟，仅对 TCP 承载的 TLS / REALITY 有效。
              </p>
            </div>
            <Toggle v-model="form.fragment" label="TLS 握手分片" />
          </div>
        </section>
      </template>

      <p v-if="sourceSub" class="flex items-start gap-2 rounded-xl bg-warn/10 px-4 py-3 text-[0.82rem] text-warn">
        <Icon name="info" class="mt-0.5" />
        该节点来自订阅「{{ sourceSub }}」，下次更新订阅时，你在这里所做的修改可能被订阅内容覆盖（「证书指纹固定」及其校验域名、「TLS 握手分片」会保留）。
      </p>
      <button type="submit" class="hidden" tabindex="-1" aria-hidden="true"></button>
    </form>

    <template #footer>
      <button type="button" class="btn" @click="editor.open = false">取消</button>
      <button type="button" class="btn btn-primary" :disabled="saving" @click="save">
        <Icon v-if="saving" name="loader" spin /> {{ isEdit ? '保存修改' : '添加节点' }}
      </button>
    </template>
  </Modal>
</template>
