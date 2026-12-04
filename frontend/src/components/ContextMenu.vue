<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { closeContextMenu, ctx } from '../stores/ui'
import Icon from './Icon.vue'

const el = ref<HTMLElement | null>(null)
const pos = ref({ left: 0, top: 0 })

// 打开后量一下菜单尺寸，避免右键点在屏幕边缘时菜单被截断
watch(
  () => [ctx.open, ctx.x, ctx.y] as const,
  async ([open]) => {
    if (!open) return
    pos.value = { left: ctx.x, top: ctx.y }
    await nextTick()
    const r = el.value?.getBoundingClientRect()
    if (!r) return
    pos.value = {
      left: Math.max(8, Math.min(ctx.x, window.innerWidth - r.width - 8)),
      top: Math.max(8, Math.min(ctx.y, window.innerHeight - r.height - 8)),
    }
  },
  { immediate: true },
)

function pick(key: string) {
  const cb = ctx.onSelect
  closeContextMenu()
  cb?.(key)
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="ctx.open"
      class="fixed inset-0 z-[55]"
      @mousedown="closeContextMenu()"
      @contextmenu.prevent="closeContextMenu()"
      @wheel.passive="closeContextMenu()"
    >
      <div
        ref="el"
        role="menu"
        class="anim-pop absolute min-w-60 rounded-xl border border-line-strong bg-surface p-1.5 shadow-[var(--shadow-pop)]"
        :style="{ left: pos.left + 'px', top: pos.top + 'px' }"
        @mousedown.stop
        @contextmenu.prevent.stop
      >
        <template v-for="it in ctx.items" :key="it.key">
          <div v-if="it.separator" class="mx-1 my-1.5 border-t border-line"></div>
          <button
            v-else
            type="button"
            role="menuitem"
            :disabled="it.disabled"
            class="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-sm transition-colors disabled:opacity-40"
            :class="it.danger ? 'text-bad hover:bg-bad/10' : 'text-fg hover:bg-surface-3'"
            @click="pick(it.key)"
          >
            <Icon v-if="it.icon" :name="it.icon" class="text-fg-subtle" :class="it.danger ? '!text-bad' : ''" />
            <span class="flex-1">{{ it.label }}</span>
            <span v-if="it.hint" class="text-[0.72rem] text-fg-subtle">{{ it.hint }}</span>
          </button>
        </template>
      </div>
    </div>
  </Teleport>
</template>
