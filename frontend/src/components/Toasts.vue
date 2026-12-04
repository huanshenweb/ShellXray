<script setup lang="ts">
import { dismissToast, toasts } from '../stores/ui'
import Icon from './Icon.vue'

const ICON = { ok: 'check', err: 'alert', info: 'info' } as const
const TONE = {
  ok: 'border-ok/35 text-ok',
  err: 'border-bad/45 text-bad',
  info: 'border-info/35 text-info',
} as const
</script>

<template>
  <Teleport to="body">
    <div
      class="pointer-events-none fixed top-4 right-4 z-[70] flex w-[min(28rem,calc(100vw-2rem))] flex-col gap-2.5"
      aria-live="polite"
    >
      <TransitionGroup name="toast">
        <div
          v-for="t in toasts"
          :key="t.id"
          role="status"
          class="pointer-events-auto flex items-start gap-3 rounded-xl border bg-surface px-4 py-3 shadow-[var(--shadow-pop)]"
          :class="TONE[t.type]"
          @click="dismissToast(t.id)"
        >
          <Icon :name="ICON[t.type]" size="1.2em" class="mt-0.5" />
          <p class="min-w-0 flex-1 text-sm leading-relaxed break-words whitespace-pre-line text-fg">{{ t.msg }}</p>
        </div>
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-enter-active,
.toast-leave-active {
  transition:
    opacity 0.2s ease,
    transform 0.2s ease;
}
.toast-enter-from {
  opacity: 0;
  transform: translateX(1.5rem);
}
.toast-leave-to {
  opacity: 0;
  transform: translateX(1.5rem) scale(0.96);
}
.toast-leave-active {
  position: absolute;
  right: 0;
  left: 0;
}
</style>
