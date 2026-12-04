<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import Icon from '../components/Icon.vue'
import Logo from '../components/Logo.vue'
import { ApiError, errMsg } from '../lib/api'
import { auth, submitAuth } from '../stores/app'

const password = ref('')
const confirm = ref('')
const show = ref(false)
const busy = ref(false)
const error = ref('')
/** 被限速(429)后剩余的等待秒数 */
const retryLeft = ref(0)
let timer: number | undefined

const setup = computed(() => auth.setupRequired)
const tooShort = computed(() => setup.value && password.value.length > 0 && password.value.length < 6)
const mismatch = computed(() => setup.value && confirm.value !== '' && confirm.value !== password.value)
const canSubmit = computed(
  () =>
    !busy.value &&
    retryLeft.value === 0 &&
    password.value.length > 0 &&
    (!setup.value || (password.value.length >= 6 && password.value === confirm.value)),
)

function startCountdown(sec: number) {
  window.clearInterval(timer)
  // 用截止时间计算剩余秒数，而不是每次 -1：浏览器会在后台标签页里降低定时器频率，逐次递减会越数越慢
  const until = Date.now() + Math.max(1, Math.round(sec)) * 1000
  const tick = () => {
    const left = Math.ceil((until - Date.now()) / 1000)
    if (left <= 0) {
      window.clearInterval(timer)
      retryLeft.value = 0
      error.value = ''
    } else {
      retryLeft.value = left
    }
  }
  tick()
  timer = window.setInterval(tick, 500)
}
onBeforeUnmount(() => window.clearInterval(timer))

async function submit() {
  if (!canSubmit.value) return
  busy.value = true
  error.value = ''
  try {
    await submitAuth(password.value)
    password.value = ''
    confirm.value = ''
  } catch (e) {
    if (e instanceof ApiError && e.status === 429) {
      startCountdown(e.retryAfter || 30)
      error.value = e.message
    } else {
      error.value = errMsg(e)
    }
  } finally {
    busy.value = false
  }
}

const POINTS = [
  { icon: 'shield', title: '故障安全', text: 'Xray 崩溃或防火墙规则丢失时自动回到直连，不会断网。' },
  { icon: 'zap', title: 'v2rayN 式体验', text: '批量真延迟测速、按延迟排序、右键菜单，Ctrl+V 直接导入。' },
  { icon: 'cpu', title: '为路由器而生', text: '低内存占用；国内 IP 直通内核转发，保留硬件加速。' },
]
</script>

<template>
  <div class="relative flex min-h-dvh items-center justify-center overflow-hidden bg-bg p-4 sm:p-8">
    <div
      class="pointer-events-none absolute inset-0 bg-[radial-gradient(60rem_40rem_at_12%_-10%,color-mix(in_oklab,var(--c-accent)_20%,transparent),transparent),radial-gradient(50rem_36rem_at_100%_110%,color-mix(in_oklab,var(--c-info)_14%,transparent),transparent)]"
    ></div>

    <div
      class="anim-pop relative grid w-full max-w-[62rem] overflow-hidden rounded-3xl border border-line bg-surface shadow-[var(--shadow-pop)] lg:grid-cols-[1.1fr_1fr]"
    >
      <!-- 品牌区(仅宽屏显示) -->
      <section class="hidden flex-col justify-between gap-10 border-r border-line bg-surface-2 p-10 lg:flex">
        <div class="flex items-center gap-3">
          <Logo size="2.6rem" />
          <div>
            <div class="text-xl font-semibold tracking-tight">ShellXray</div>
            <div class="text-[0.82rem] text-fg-subtle">路由器 Xray 透明代理面板</div>
          </div>
        </div>
        <ul class="space-y-6">
          <li v-for="p in POINTS" :key="p.title" class="flex gap-4">
            <div class="flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent/12 text-accent">
              <Icon :name="p.icon" size="1.25em" />
            </div>
            <div>
              <div class="font-medium">{{ p.title }}</div>
              <p class="mt-0.5 text-sm leading-relaxed text-fg-muted">{{ p.text }}</p>
            </div>
          </li>
        </ul>
        <p class="text-[0.78rem] text-fg-subtle">面板只在局域网内可访问；登录凭据通过 HttpOnly Cookie 保存。</p>
      </section>

      <!-- 表单区 -->
      <form class="flex flex-col justify-center gap-5 p-8 sm:p-12" @submit.prevent="submit">
        <div class="flex items-center gap-3 lg:hidden">
          <Logo size="2.2rem" />
          <span class="text-lg font-semibold tracking-tight">ShellXray</span>
        </div>
        <div>
          <h1 class="text-2xl font-semibold tracking-tight">{{ setup ? '设置管理密码' : '登录面板' }}</h1>
          <p class="mt-1.5 text-sm text-fg-muted">
            {{ setup ? '首次使用，请为面板设置一个管理密码（至少 6 位）。' : '请输入管理密码以继续。' }}
          </p>
        </div>

        <div>
          <label class="field-label" for="pw">{{ setup ? '新密码' : '密码' }}</label>
          <div class="relative">
            <input
              id="pw"
              v-model="password"
              :type="show ? 'text' : 'password'"
              class="input pr-11"
              :class="tooShort ? '!border-bad' : ''"
              autocomplete="current-password"
              autofocus
              :disabled="busy"
            />
            <button
              type="button"
              class="absolute inset-y-0 right-0 flex w-11 items-center justify-center text-fg-subtle hover:text-fg"
              :aria-label="show ? '隐藏密码' : '显示密码'"
              tabindex="-1"
              @click="show = !show"
            >
              <Icon :name="show ? 'eye-off' : 'eye'" />
            </button>
          </div>
          <p v-if="tooShort" class="field-hint !text-bad">密码至少需要 6 位</p>
        </div>

        <div v-if="setup">
          <label class="field-label" for="pw2">确认密码</label>
          <input
            id="pw2"
            v-model="confirm"
            :type="show ? 'text' : 'password'"
            class="input"
            :class="mismatch ? '!border-bad' : ''"
            autocomplete="new-password"
            :disabled="busy"
          />
          <p v-if="mismatch" class="field-hint !text-bad">两次输入的密码不一致</p>
        </div>

        <div
          v-if="error"
          class="flex gap-2.5 rounded-xl border border-bad/35 bg-bad/10 px-4 py-3 text-sm text-bad"
          role="alert"
        >
          <Icon name="alert" class="mt-0.5" />
          <span class="whitespace-pre-line">{{ error }}</span>
        </div>

        <button type="submit" class="btn btn-primary !py-2.5 text-[0.95rem]" :disabled="!canSubmit">
          <Icon v-if="busy" name="loader" spin />
          <template v-if="retryLeft > 0">请 {{ retryLeft }} 秒后重试</template>
          <template v-else>{{ busy ? '请稍候…' : setup ? '设置密码并进入' : '登录' }}</template>
        </button>
      </form>
    </div>
  </div>
</template>
