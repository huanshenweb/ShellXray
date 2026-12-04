<script setup lang="ts">
import { computed } from 'vue'

/** 双曲线实时流量图：上行 / 下行，纯 SVG，随容器宽度拉伸 */
const props = withDefaults(
  defineProps<{
    up: number[]
    down: number[]
    /** 横轴一共容纳多少个采样点(每秒 1 个) */
    points?: number
  }>(),
  { points: 90 },
)

const W = 100
const H = 40

const max = computed(() => Math.max(4096, ...props.up, ...props.down))

function coords(series: number[]): [number, number][] {
  const n = props.points
  const step = W / (n - 1)
  const len = series.length
  return series.map((v, i) => [W - (len - 1 - i) * step, H - 2 - (v / max.value) * (H - 6)])
}

function line(series: number[]): string {
  const c = coords(series)
  if (c.length < 2) return ''
  return c.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join(' ')
}

function area(series: number[]): string {
  const c = coords(series)
  if (c.length < 2) return ''
  const first = c[0]
  const last = c[c.length - 1]
  return `${line(series)} L${last[0].toFixed(2)} ${H} L${first[0].toFixed(2)} ${H} Z`
}

const upLine = computed(() => line(props.up))
const downLine = computed(() => line(props.down))
const upArea = computed(() => area(props.up))
const downArea = computed(() => area(props.down))
</script>

<template>
  <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" class="h-full w-full overflow-visible" role="img" aria-label="实时流量曲线">
    <defs>
      <linearGradient id="sx-g-down" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--c-info)" stop-opacity="0.35" />
        <stop offset="100%" stop-color="var(--c-info)" stop-opacity="0" />
      </linearGradient>
      <linearGradient id="sx-g-up" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--c-ok)" stop-opacity="0.3" />
        <stop offset="100%" stop-color="var(--c-ok)" stop-opacity="0" />
      </linearGradient>
    </defs>
    <line x1="0" :y1="H - 2" :x2="W" :y2="H - 2" stroke="var(--c-line)" stroke-width="1" vector-effect="non-scaling-stroke" />
    <path v-if="downArea" :d="downArea" fill="url(#sx-g-down)" />
    <path v-if="upArea" :d="upArea" fill="url(#sx-g-up)" />
    <path
      v-if="downLine"
      :d="downLine"
      fill="none"
      stroke="var(--c-info)"
      stroke-width="2"
      stroke-linejoin="round"
      stroke-linecap="round"
      vector-effect="non-scaling-stroke"
    />
    <path
      v-if="upLine"
      :d="upLine"
      fill="none"
      stroke="var(--c-ok)"
      stroke-width="2"
      stroke-linejoin="round"
      stroke-linecap="round"
      vector-effect="non-scaling-stroke"
    />
  </svg>
</template>
