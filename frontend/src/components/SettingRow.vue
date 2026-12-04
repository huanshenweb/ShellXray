<script setup lang="ts">
defineProps<{ title: string; desc?: string }>()
</script>

<template>
  <div class="flex items-start justify-between gap-6 py-3.5 first:pt-0 last:pb-0">
    <div class="min-w-0">
      <div class="text-sm font-medium">{{ title }}</div>
      <p v-if="desc" class="mt-0.5 text-[0.8rem] leading-relaxed text-fg-subtle">{{ desc }}</p>
    </div>
    <div class="shrink-0"><slot /></div>
  </div>
</template>
