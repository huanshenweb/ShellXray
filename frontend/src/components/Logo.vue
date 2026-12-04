<script lang="ts">
// 每个实例的渐变 id 必须唯一：页面里常同时存在多个 Logo(侧栏 / 手机顶栏 / 登录页)，
// 而 `display:none` 容器里的 <defs> 不会被引用，id 重复时会让可见的那个 Logo 变成空白
let seq = 0
</script>

<script setup lang="ts">
withDefaults(defineProps<{ size?: string }>(), { size: '2rem' })
const gid = `sx-logo-g-${++seq}`
</script>

<template>
  <svg viewBox="0 0 32 32" :width="size" :height="size" aria-hidden="true" class="shrink-0">
    <defs>
      <linearGradient :id="gid" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#7c9bff" />
        <stop offset="1" stop-color="#8b5cf6" />
      </linearGradient>
    </defs>
    <rect width="32" height="32" rx="9" :fill="`url(#${gid})`" />
    <path d="M9.5 9.5l13 13M22.5 9.5l-13 13" stroke="#fff" stroke-width="2.6" stroke-linecap="round" />
    <circle cx="16" cy="16" r="3.4" fill="#fff" />
  </svg>
</template>
