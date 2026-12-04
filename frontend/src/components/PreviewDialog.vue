<script setup lang="ts">
import { computed } from 'vue'
import { copyToClipboard } from '../lib/clipboard'
import { app, nodeNameOf } from '../stores/app'
import { openPreview, preview } from '../stores/nodes'
import { notify } from '../stores/ui'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

const name = computed(() => nodeNameOf(preview.id) || '节点')
// 节点在弹窗打开期间被订阅更新删除时，刷新 / 复制没有意义
const exists = computed(() => !!app.config?.nodes.some((n) => n.id === preview.id))

async function copy(text: string, what: string) {
  const ok = await copyToClipboard(text)
  if (ok) notify(`已复制${what}`)
  else notify('复制失败，请手动选中文本复制', 'err')
}
</script>

<template>
  <Modal
    :open="preview.open"
    :title="`Outbound JSON · ${name}`"
    :subtitle="preview.revealed ? '⚠ 当前显示明文凭据，请勿截图或外传' : '密码 / UUID 等敏感字段已打码'"
    width="lg"
    @close="preview.open = false"
  >
    <div class="space-y-4">
      <pre
        class="max-h-[55vh] overflow-auto rounded-xl border border-line bg-bg p-4 font-mono text-[0.8rem] leading-relaxed break-all whitespace-pre-wrap text-fg-muted"
        >{{ preview.json }}</pre
      >
      <div v-if="preview.revealed && preview.link">
        <div class="field-label">分享链接</div>
        <div class="flex gap-2">
          <input :value="preview.link" readonly class="input font-mono text-[0.8rem]" @focus="($event.target as HTMLInputElement).select()" />
          <button type="button" class="btn shrink-0" @click="copy(preview.link, '分享链接')"><Icon name="copy" /> 复制</button>
        </div>
      </div>
    </div>
    <template #footer>
      <button
        v-if="exists"
        type="button"
        class="btn mr-auto"
        @click="openPreview(preview.id, !preview.revealed)"
      >
        <Icon :name="preview.revealed ? 'eye-off' : 'eye'" /> {{ preview.revealed ? '重新隐藏敏感信息' : '显示明文凭据' }}
      </button>
      <button type="button" class="btn" @click="copy(preview.json, ' JSON')"><Icon name="copy" /> 复制 JSON</button>
      <button type="button" class="btn btn-primary" @click="preview.open = false">关闭</button>
    </template>
  </Modal>
</template>
