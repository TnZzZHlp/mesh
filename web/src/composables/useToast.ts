import { ref } from 'vue'

export type ToastKind = 'success' | 'error' | 'info'

export interface ToastItem {
  id: number
  kind: ToastKind
  message: string
}

const toasts = ref<ToastItem[]>([])
let nextId = 1

export function useToast() {
  function dismiss(id: number) {
    toasts.value = toasts.value.filter(t => t.id !== id)
  }

  function push(message: string, kind: ToastKind = 'info', duration = 3500) {
    const id = nextId++
    toasts.value.push({ id, kind, message })
    if (duration > 0) {
      window.setTimeout(() => dismiss(id), duration)
    }
  }

  return {
    toasts,
    dismiss,
    success: (msg: string) => push(msg, 'success', 3000),
    error: (msg: string) => push(msg, 'error', 5000),
    info: (msg: string) => push(msg, 'info', 3000),
  }
}
