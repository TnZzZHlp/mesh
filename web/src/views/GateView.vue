<script setup lang="ts">
import { ref } from 'vue'
import { ApiError } from '@/services/api'
import { authenticate } from '@/services/webauthn'
import type { Status } from '@/types/mesh'

const props = defineProps<{ session: Status }>()
const emit = defineEmits<{ check: [] }>()
const label = ref('')
const setupToken = ref('')
const busy = ref(false)
const error = ref('')

async function submit() {
  busy.value = true
  error.value = ''
  try {
    await authenticate(
      props.session.setup_required ? label.value.trim() : undefined,
      props.session.setup_required && props.session.setup_token_required ? setupToken.value.trim() : undefined,
    )
    emit('check')
  } catch (e) {
    if (e instanceof ApiError && e.status === 403 && !props.session.setup_required) return emit('check')
    error.value = e instanceof DOMException && e.name === 'NotAllowedError'
      ? '验证已取消或超时，请重试' : String(e)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="center">
    <form class="gate" @submit.prevent="submit">
      <div class="art" aria-hidden="true">
        <svg viewBox="0 0 460 160" preserveAspectRatio="none" width="100%" height="100%">
          <path v-for="n in 32" :key="n" :d="`M-5 ${44+n*2.7} C100 ${180-n*5},125 ${-40+n*6},230 85 S365 ${178-n*6},465 ${36+n*3}`" stroke="currentColor" fill="none" stroke-width=".65"/>
        </svg>
        <svg class="finger" viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round">
          <path d="M10 10a20 20 0 0 1 28 0M5 27v-3a19 19 0 0 1 38 0v5M8 35c3-5 2-9 3-14a13.5 13.5 0 0 1 26 0c1 5-1 9 3 15M12 40c4-6 4-10 4-16a8 8 0 0 1 16 0c0 7 0 11 4 17M18 43c4-8 3-13 3-19a3 3 0 0 1 6 0c0 9 0 13 3 20M25 38l-1 7"/>
        </svg>
      </div>
      <h1>{{ session.setup_required ? '首次必须绑定 Passkey' : '使用 Passkey 解锁' }}</h1>
      <p>{{ session.setup_required ? '绑定设备通行密钥后，即可访问网络控制台。' : '使用已绑定的通行密钥验证身份，访问网络控制台。' }}</p>
      <label v-if="session.setup_required && session.setup_token_required">初始化口令 (Setup Token)
        <input v-model="setupToken" required maxlength="128" placeholder="查看服务端启动日志中的 Setup Token" autocomplete="off">
      </label>
      <label v-if="session.setup_required">设备备注名
        <input v-model="label" required maxlength="80" placeholder="例如 MacBook Touch ID" autocomplete="off">
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" :disabled="busy || (session.setup_required && (!label.trim() || (session.setup_token_required && !setupToken.trim())))">
        {{ busy ? '等待设备验证…' : session.setup_required ? '绑定 Passkey' : '解锁控制台' }}
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 12h16m-7-7 7 7-7 7"/></svg>
      </button>
      <small>
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2 4 5v6q0 7 8 11 8-4 8-11V5Z M8 11l3 3 5-5"/></svg>
        WebAuthn · {{ session.rp_origin }}
      </small>
    </form>
  </main>
</template>
