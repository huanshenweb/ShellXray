<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { handlePastedText, importBusy, importReport } from '../stores/nodes'
import { importDialog } from '../stores/ui'
import Icon from './Icon.vue'
import Modal from './Modal.vue'

const ta = ref<HTMLTextAreaElement | null>(null)

watch(
  () => importDialog.open,
  (open) => {
    if (open) nextTick(() => ta.value?.focus())
  },
)

function doImport() {
  if (importBusy.value || !importDialog.text.trim()) return
  void handlePastedText(importDialog.text)
}
</script>

<template>
  <Modal
    :open="importDialog.open"
    title="导入节点"
    subtitle="支持分享链接、Base64 订阅内容与 Xray 出站 JSON"
    width="lg"
    @close="importDialog.open = false"
  >
    <div class="space-y-4">
      <textarea
        ref="ta"
        v-model="importDialog.text"
        class="input h-64 font-mono text-[0.82rem] leading-relaxed"
        placeholder="ssv://…&#10;vless://…&#10;vmess://…&#10;trojan://…&#10;ss://…&#10;hysteria2://…&#10;&#10;每行一条；也可以直接粘贴 Base64 编码的订阅内容。"
        spellcheck="false"
        @keydown.ctrl.enter.prevent="doImport"
        @keydown.meta.enter.prevent="doImport"
      ></textarea>
      <p class="text-[0.78rem] leading-relaxed text-fg-subtle">
        提示：在节点页的空白处直接按 <span class="kbd">Ctrl</span> + <span class="kbd">V</span> 也能导入；
        粘贴单个 <code>http(s)://</code> 链接时会当作订阅地址，自动跳转到订阅页。
      </p>

      <div v-if="importReport" class="space-y-3 rounded-xl border border-line bg-surface-2 p-4 text-sm">
        <div class="flex flex-wrap items-center gap-x-5 gap-y-1">
          <span class="text-ok">新增 <b class="font-mono">{{ importReport.added }}</b> 个</span>
          <span class="text-fg-muted">重复 <b class="font-mono">{{ importReport.dup }}</b> 个</span>
          <span :class="importReport.skipped.length ? 'text-warn' : 'text-fg-muted'">
            跳过 <b class="font-mono">{{ importReport.skipped.length }}</b> 行
          </span>
        </div>
        <ul v-if="importReport.warnings.length" class="space-y-1 text-[0.82rem] text-warn">
          <li v-for="(w, i) in importReport.warnings" :key="i" class="flex gap-2">
            <Icon name="alert" class="mt-0.5" /><span>{{ w }}</span>
          </li>
        </ul>
        <div v-if="importReport.skipped.length" class="max-h-48 space-y-1.5 overflow-y-auto">
          <div class="text-[0.75rem] font-medium text-fg-subtle">被跳过的内容</div>
          <div
            v-for="(s, i) in importReport.skipped"
            :key="i"
            class="rounded-lg bg-surface px-3 py-2 text-[0.78rem] leading-relaxed"
          >
            <span class="text-fg-subtle">第 {{ s.line }} 行：</span>
            <span class="font-mono break-all text-fg-muted">{{ s.preview }}</span>
            <div class="text-warn">{{ s.reason }}</div>
          </div>
        </div>
      </div>
    </div>

    <template #footer>
      <span class="mr-auto text-[0.75rem] text-fg-subtle"><span class="kbd">Ctrl</span>+<span class="kbd">Enter</span> 导入</span>
      <button type="button" class="btn" @click="importDialog.text = ''">清空</button>
      <button type="button" class="btn" @click="importDialog.open = false">关闭</button>
      <button type="button" class="btn btn-primary" :disabled="importBusy || !importDialog.text.trim()" @click="doImport">
        <Icon v-if="importBusy" name="loader" spin /> 导入
      </button>
    </template>
  </Modal>
</template>
