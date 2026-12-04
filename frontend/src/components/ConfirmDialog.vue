<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { confirmState, resolveConfirm } from '../stores/ui'
import Icon from './Icon.vue'

const cancelBtn = ref<HTMLButtonElement | null>(null)
const okBtn = ref<HTMLButtonElement | null>(null)

watch(
  () => confirmState.open,
  (v) => {
    // 危险操作默认聚焦「取消」，避免手滑回车就删掉
    if (v) nextTick(() => (confirmState.danger ? cancelBtn.value : okBtn.value)?.focus())
  },
)
</script>

<template>
  <Teleport to="body">
    <div
      v-if="confirmState.open"
      class="anim-fade fixed inset-0 z-[60] flex items-center justify-center bg-black/65 p-4 backdrop-blur-[2px]"
      @mousedown.self="resolveConfirm(false)"
    >
      <div
        role="alertdialog"
        aria-modal="true"
        class="anim-pop w-full max-w-md rounded-2xl border border-line bg-surface p-6 shadow-[var(--shadow-pop)]"
      >
        <div class="flex gap-4">
          <div
            class="flex size-10 shrink-0 items-center justify-center rounded-full"
            :class="confirmState.danger ? 'bg-bad/15 text-bad' : 'bg-accent/15 text-accent'"
          >
            <Icon :name="confirmState.danger ? 'alert' : 'info'" size="1.3em" />
          </div>
          <div class="min-w-0 flex-1">
            <h3 class="text-base font-semibold text-fg">{{ confirmState.title }}</h3>
            <p
              class="mt-2 max-h-60 overflow-y-auto text-sm leading-relaxed break-all whitespace-pre-line text-fg-muted"
            >
              {{ confirmState.message }}
            </p>
          </div>
        </div>
        <div class="mt-6 flex justify-end gap-3">
          <button ref="cancelBtn" type="button" class="btn" @click="resolveConfirm(false)">取消</button>
          <button
            ref="okBtn"
            type="button"
            class="btn"
            :class="confirmState.danger ? 'btn-danger' : 'btn-primary'"
            @click="resolveConfirm(true)"
          >
            {{ confirmState.okText }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
