<script setup lang="ts">
defineProps<{ modelValue: boolean; disabled?: boolean; label?: string }>()
const emit = defineEmits<{ (e: 'update:modelValue', v: boolean): void }>()
</script>

<template>
  <button
    type="button"
    role="switch"
    :aria-checked="modelValue"
    :aria-label="label"
    :disabled="disabled"
    class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50"
    :class="modelValue ? 'border-transparent bg-accent' : 'border-line-strong bg-surface-3'"
    @click="emit('update:modelValue', !modelValue)"
  >
    <span
      class="absolute top-1/2 left-0.5 size-[1.1rem] -translate-y-1/2 rounded-full bg-white shadow transition-transform"
      :class="modelValue ? 'translate-x-5' : ''"
    ></span>
  </button>
</template>
