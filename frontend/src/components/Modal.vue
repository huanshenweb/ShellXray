<script setup lang="ts">
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { registerModal, unregisterModal } from '../stores/ui'
import Icon from './Icon.vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title?: string
    subtitle?: string
    width?: 'sm' | 'md' | 'lg' | 'xl'
  }>(),
  { width: 'md' },
)
const emit = defineEmits<{ (e: 'close'): void }>()

const WIDTHS = { sm: 'max-w-md', md: 'max-w-xl', lg: 'max-w-3xl', xl: 'max-w-5xl' }
const panel = ref<HTMLElement | null>(null)
let modalId = 0

watch(
  () => props.open,
  (v) => {
    if (v) {
      modalId = registerModal(() => emit('close'))
      nextTick(() => {
        // 内容里有 autofocus 的输入框就让它自己聚焦，否则聚焦弹窗本身(便于 Tab 与屏幕阅读器)
        if (panel.value && !panel.value.contains(document.activeElement)) panel.value.focus()
      })
    } else if (modalId) {
      unregisterModal(modalId)
      modalId = 0
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  if (modalId) unregisterModal(modalId)
})
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="anim-fade fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 backdrop-blur-[2px] sm:items-center sm:p-8"
      @mousedown.self="emit('close')"
    >
      <div
        ref="panel"
        tabindex="-1"
        role="dialog"
        aria-modal="true"
        :aria-label="title"
        class="anim-pop my-auto flex max-h-[calc(100dvh-2rem)] w-full flex-col rounded-2xl border border-line bg-surface shadow-[var(--shadow-pop)] focus:outline-none sm:max-h-[calc(100dvh-4rem)]"
        :class="WIDTHS[width]"
      >
        <header class="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div class="min-w-0">
            <h2 class="text-base font-semibold tracking-tight text-fg">{{ title }}</h2>
            <p v-if="subtitle" class="mt-0.5 text-[0.82rem] text-fg-subtle">{{ subtitle }}</p>
          </div>
          <div class="flex shrink-0 items-center gap-2">
            <slot name="header-extra" />
            <button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label="关闭" @click="emit('close')">
              <Icon name="x" />
            </button>
          </div>
        </header>
        <div class="min-h-0 flex-1 overflow-y-auto px-6 py-5">
          <slot />
        </div>
        <footer
          v-if="$slots.footer"
          class="flex flex-wrap items-center justify-end gap-3 border-t border-line px-6 py-4"
        >
          <slot name="footer" />
        </footer>
      </div>
    </div>
  </Teleport>
</template>
