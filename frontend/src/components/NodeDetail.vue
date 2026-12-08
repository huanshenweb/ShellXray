<script setup lang="ts">
import { computed } from 'vue'
import Icon from './Icon.vue'
import ProtoBadge from './ProtoBadge.vue'
import { app, proxyState } from '../stores/app'
import {
  clearSelection,
  copyShareLinks,
  delayKind,
  delayText,
  delayTip,
  detailNode,
  isTcpResult,
  openEditNode,
  openPreview,
  orderedSelectedIds,
  requestDeleteNodes,
  runSpeedtest,
  selectNode,
  selectedIds,
} from '../stores/nodes'

const multi = computed(() => selectedIds.value.size > 1)
const node = detailNode
const isActive = computed(() => !!node.value && node.value.id === app.config?.active_node_id)
const busyTest = computed(() => app.speedtest.running)

const sourceName = computed(() => {
  const n = node.value
  if (!n) return ''
  if (!n.sub_id) return '手动添加'
  const sub = app.config?.subscriptions.find((s) => s.id === n.sub_id)
  return sub ? `订阅「${sub.name}」` : '订阅（已删除）'
})

const rows = computed<[string, string][]>(() => {
  const n = node.value
  if (!n) return []
  const r: [string, string][] = []
  r.push(['服务器', `${n.address}:${n.port}`])
  if (n.protocol === 'ssveil') {
    const m = n.ssv_mode || (n.sni && n.sni !== n.address ? 'shadow' : 'web')
    const modeLabel =
      m === 'shadow' ? 'Mode B 无域名借站' : m === 'cdn' ? 'CDN 端到端加密' : 'Mode A 自有域名真站'
    r.push(['拟态模式', modeLabel])
    r.push(['承载协议', n.alpn || (m === 'web' ? 'h2,h3 (双栈自动熔断)' : 'h2 (TLS 1.3)')])
    const shp = n.ssv_shaping || 'balanced'
    r.push([
      '流量塑形',
      shp === 'stealth' ? '高强拟态掩护' : shp === 'lowlat' ? '游戏低延迟优先' : '三阶段均衡抗分析',
    ])
    if (n.sni) r.push(['伪装 SNI', n.sni])
    r.push(['浏览器指纹', n.fingerprint || 'chrome'])
    if (n.tls_pcs) r.push(['证书固定', '已设置 SHA256 指纹'])
    return r
  }
  r.push(['传输', n.protocol === 'hysteria2' ? 'QUIC (Hysteria2)' : n.network || 'tcp'])
  r.push(['安全', n.security || 'none'])
  if (n.sni) r.push(['SNI', n.sni])
  if (n.fingerprint && n.security && n.security !== 'none') r.push(['指纹', n.fingerprint])
  if (n.flow) r.push(['Flow', n.flow])
  if (n.cipher && (n.protocol === 'vmess' || n.protocol === 'shadowsocks')) r.push(['加密', n.cipher])
  if (n.host) r.push(['Host', n.host])
  if (n.path) r.push(['Path', n.path])
  if (n.service_name) r.push(['ServiceName', n.service_name])
  if (n.alpn) r.push(['ALPN', n.alpn])
  if (n.security === 'reality' && n.reality_sid) r.push(['ShortID', n.reality_sid])
  if (n.tls_pcs) r.push(['证书固定', '已设置指纹']) 
  if (n.obfs) r.push(['混淆', n.obfs])
  if (n.fragment) r.push(['TLS 分片', '开启'])
  return r
})

const kind = computed(() => (node.value ? delayKind(node.value.id) : 'idle'))
const KIND_TONE: Record<string, string> = {
  idle: 'text-fg-subtle',
  testing: 'text-accent',
  ok: 'text-ok',
  warn: 'text-warn',
  slow: 'text-orange-400',
  bad: 'text-bad',
}
const failReason = computed(() => {
  const n = node.value
  if (!n || kind.value !== 'bad') return ''
  return delayTip(n.id)
})
const tcpNote = computed(() => (node.value && isTcpResult(node.value.id) ? delayTip(node.value.id) : ''))
</script>

<template>
  <div class="card flex h-full min-h-0 flex-col overflow-hidden">
    <!-- 多选 -->
    <template v-if="multi">
      <div class="card-head">
        <h3 class="card-title"><Icon name="check" class="text-accent" /> 已选择 {{ selectedIds.size }} 个节点</h3>
        <button type="button" class="btn btn-ghost btn-sm" @click="clearSelection()">取消选择</button>
      </div>
      <div class="card-body space-y-3">
        <p class="text-sm leading-relaxed text-fg-muted">对所选节点执行批量操作。按住 Ctrl 或 Shift 可继续增减选择。</p>
        <div class="grid grid-cols-2 gap-2.5">
          <button type="button" class="btn" :disabled="busyTest" @click="runSpeedtest(orderedSelectedIds(), 'real')">
            <Icon name="zap" /> 真延迟测速
          </button>
          <button type="button" class="btn" :disabled="busyTest" @click="runSpeedtest(orderedSelectedIds(), 'tcp')">
            <Icon name="activity" /> TCPing
          </button>
          <button type="button" class="btn" @click="copyShareLinks(orderedSelectedIds())"><Icon name="copy" /> 复制链接</button>
          <button type="button" class="btn btn-danger" @click="requestDeleteNodes(orderedSelectedIds())">
            <Icon name="trash" /> 删除
          </button>
        </div>
      </div>
    </template>

    <!-- 单个节点 -->
    <template v-else-if="node">
      <div class="px-5 pt-5">
        <div class="flex items-start gap-3">
          <ProtoBadge :protocol="node.protocol" class="mt-0.5" />
          <h3 class="min-w-0 flex-1 text-[1.05rem] leading-snug font-semibold break-words">{{ node.name }}</h3>
        </div>
        <div class="mt-2 flex flex-wrap items-center gap-2 text-[0.78rem] text-fg-subtle">
          <span class="badge bg-surface-3 text-fg-muted">{{ sourceName }}</span>
          <span v-if="isActive" class="badge bg-ok/15 text-ok">
            <span class="dot bg-ok" :class="proxyState === 'on' ? 'dot-live' : ''"></span>使用中
          </span>
        </div>
      </div>

      <div class="min-h-0 flex-1 space-y-5 overflow-y-auto px-5 py-5">
        <section class="rounded-xl border border-line bg-surface-2 p-4">
          <div class="flex items-baseline justify-between gap-3">
            <span class="text-[0.75rem] text-fg-subtle">延迟</span>
            <span class="font-mono text-[1.5rem] leading-none font-semibold tabular-nums" :class="KIND_TONE[kind]">
              {{ delayText(node.id) }}
            </span>
          </div>
          <p v-if="failReason" class="mt-3 rounded-lg bg-bad/10 px-3 py-2 text-[0.8rem] leading-relaxed break-words text-bad">
            {{ failReason }}
          </p>
          <p v-else-if="tcpNote" class="mt-3 text-[0.78rem] leading-relaxed text-fg-subtle">
            这是 TCPing 结果：只代表服务器端口可达，不代表节点可用。请用「真延迟」确认。
          </p>
          <p v-else-if="kind === 'idle'" class="mt-3 text-[0.78rem] text-fg-subtle">尚未测速。</p>
        </section>

        <dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2.5 text-sm">
          <template v-for="[k, v] in rows" :key="k">
            <dt class="text-[0.78rem] text-fg-subtle">{{ k }}</dt>
            <dd class="min-w-0 font-mono text-[0.8rem] break-all text-fg-muted">{{ v }}</dd>
          </template>
        </dl>
      </div>

      <div class="space-y-2.5 border-t border-line p-4">
        <button type="button" class="btn btn-primary w-full" :disabled="isActive || !!app.busy" @click="selectNode(node.id)">
          <Icon name="play" /> {{ isActive ? '当前正在使用' : '启用此节点' }}
        </button>
        <div class="grid grid-cols-2 gap-2.5">
          <button type="button" class="btn" :disabled="busyTest" @click="runSpeedtest([node.id], 'real')">
            <Icon name="zap" /> 真延迟
          </button>
          <button type="button" class="btn" :disabled="busyTest" @click="runSpeedtest([node.id], 'tcp')">
            <Icon name="activity" /> TCPing
          </button>
          <button type="button" class="btn" @click="openEditNode(node)"><Icon name="pencil" /> 编辑</button>
          <button type="button" class="btn" @click="openPreview(node.id, false)"><Icon name="braces" /> JSON</button>
          <button type="button" class="btn" @click="copyShareLinks([node.id])"><Icon name="copy" /> 复制链接</button>
          <button type="button" class="btn btn-danger" @click="requestDeleteNodes([node.id])">
            <Icon name="trash" /> 删除
          </button>
        </div>
      </div>
    </template>

    <!-- 未选择 -->
    <div v-else class="flex flex-1 flex-col items-center justify-center gap-4 p-8 text-center">
      <div class="flex size-14 items-center justify-center rounded-2xl bg-surface-3 text-fg-subtle">
        <Icon name="globe" size="1.7em" />
      </div>
      <div>
        <p class="font-medium">未选择节点</p>
        <p class="mt-1.5 text-[0.82rem] leading-relaxed text-fg-subtle">
          单击一行查看详情，双击或按 Enter 启用该节点。<br />
          右键打开更多操作。
        </p>
      </div>
    </div>
  </div>
</template>
