<script setup lang="ts" generic="T extends string">
defineProps<{
  modelValue: T
  options: { value: T; label: string; title?: string }[]
  size?: 'sm' | 'md'
}>()
const emit = defineEmits<{ (e: 'update:modelValue', v: T): void }>()
</script>

<template>
  <div class="inline-flex gap-1 rounded-xl border border-line bg-surface-2 p-1" role="radiogroup">
    <button
      v-for="o in options"
      :key="o.value"
      type="button"
      role="radio"
      :aria-checked="modelValue === o.value"
      :title="o.title"
      class="rounded-lg font-medium whitespace-nowrap transition-colors"
      :class="[
        size === 'sm' ? 'px-2.5 py-1 text-[0.8rem]' : 'px-3.5 py-1.5 text-sm',
        modelValue === o.value
          ? 'bg-accent text-accent-fg shadow-sm'
          : 'text-fg-muted hover:bg-surface-3 hover:text-fg',
      ]"
      @click="emit('update:modelValue', o.value)"
    >
      {{ o.label }}
    </button>
  </div>
</template>
