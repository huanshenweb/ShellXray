<script setup lang="ts">
import { computed } from 'vue'
import { protoShort } from '../lib/format'

const props = defineProps<{ protocol: string }>()

const tone = computed(() => {
  switch (props.protocol.toLowerCase()) {
    case 'vless':
      return 'bg-accent/15 text-accent'
    case 'vmess':
      return 'bg-info/15 text-info'
    case 'trojan':
      return 'bg-warn/15 text-warn'
    case 'shadowsocks':
      return 'bg-ok/15 text-ok'
    case 'ssveil':
      return 'bg-violet/15 text-violet'
    case 'hysteria2':
      return 'bg-fuchsia/15 text-fuchsia'
    default:
      return 'bg-surface-3 text-fg-muted'
  }
})
</script>

<template>
  <span class="badge min-w-[3.2rem] justify-center tracking-wide" :class="tone">{{ protoShort(protocol) }}</span>
</template>
