import { ref } from 'vue'
import { api, ApiError, errMsg } from '../lib/api'
import { app, loadState } from './app'
import { groupTab } from './nodes'
import { askConfirm, notify } from './ui'

/** 订阅相关操作正在进行(添加 / 更新)：界面据此禁用按钮、显示转圈 */
export const subBusy = ref(false)

export async function createSub(name: string, url: string): Promise<boolean> {
  if (!url.trim()) return false
  subBusy.value = true
  try {
    const res = await api<{ node_count: number; warnings?: string[] }>('/api/subscriptions', {
      method: 'POST',
      json: { name, url },
    })
    await loadState()
    const w = res.warnings || []
    notify(
      `订阅添加成功，同步 ${res.node_count} 个节点${w.length ? `；提示：${w[0]}` : ''}`,
      'ok',
      w.length ? 9000 : 4200,
    )
    return true
  } catch (e) {
    // 订阅可能已经建好但首次拉取失败：刷新一下列表再报错，界面才与服务端一致
    await loadState().catch(() => {})
    // 后端对「已保存但首次拉取失败」返回 502 + 「订阅已保存…」：此时订阅已经存在，
    // 表单必须清掉(返回 true)，否则用户再点一次就会创建出重复订阅
    const saved = e instanceof ApiError && e.status === 502 && e.message.startsWith('订阅已保存')
    notify(saved ? `${errMsg(e)}。可稍后在下方卡片点「更新」重试` : errMsg(e), 'err', saved ? 9000 : undefined)
    return saved
  } finally {
    subBusy.value = false
  }
}

export async function refreshSub(id?: string) {
  subBusy.value = true
  try {
    if (id) {
      const res = await api<{ node_count: number; warnings?: string[] }>(`/api/subscriptions/${id}`, {
        method: 'POST',
      })
      const w = res.warnings || []
      notify(
        `订阅更新完成（${res.node_count} 个节点）${w.length ? `；提示：${w[0]}` : ''}`,
        'ok',
        w.length ? 9000 : 4200,
      )
    } else {
      const res = await api<{ results?: { ok: boolean; error?: string }[] }>('/api/subscriptions/refresh-all', {
        method: 'POST',
      })
      const results = res.results || []
      const failed = results.filter((r) => !r.ok)
      if (failed.length) {
        // 后端对单个订阅的失败不会让整个请求报错，这里必须把失败明确告诉用户
        notify(
          `已刷新 ${results.length - failed.length} 个订阅，${failed.length} 个失败：${failed[0].error || '未知错误'}`,
          'err',
          9000,
        )
      } else {
        notify(`全部订阅已刷新（${results.length} 个）`)
      }
    }
    await loadState()
  } catch (e) {
    notify(errMsg(e), 'err')
  } finally {
    subBusy.value = false
  }
}

export async function removeSub(id: string) {
  const c = app.config
  if (!c) return
  const sub = c.subscriptions.find((s) => s.id === id)
  const subNodes = c.nodes.filter((n) => n.sub_id === id)
  const hasActive = subNodes.some((n) => n.id === c.active_node_id)
  const ok = await askConfirm({
    title: `删除订阅「${sub?.name || '未命名'}」？`,
    message:
      `该订阅下的 ${subNodes.length} 个节点会一并删除。` +
      (hasActive ? '\n\n⚠ 其中包含当前活动节点：删除后会自动切换到列表中的第一个节点。' : ''),
    okText: '删除订阅',
    danger: true,
  })
  if (!ok) return
  try {
    await api(`/api/subscriptions/${id}`, { method: 'DELETE' })
    if (groupTab.value === id) groupTab.value = 'all'
    await loadState()
    notify('已删除订阅及其关联节点')
  } catch (e) {
    notify(errMsg(e), 'err')
  }
}
