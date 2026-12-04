/** 后端返回的业务错误(HTTP 非 2xx)。429 时 retryAfter 是需要等待的秒数 */
export class ApiError extends Error {
  status: number
  retryAfter: number
  constructor(message: string, status: number, retryAfter = 0) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.retryAfter = retryAfter
  }
}

let unauthorizedHandler: (() => void) | null = null
/** 登录态失效(401)时的统一回调：回到登录页 */
export function onUnauthorized(fn: () => void) {
  unauthorizedHandler = fn
}

export interface ApiInit extends Omit<RequestInit, 'body'> {
  /** 自动序列化为 JSON 并带上 Content-Type */
  json?: unknown
  body?: BodyInit | null
}

export async function api<T = any>(url: string, init: ApiInit = {}): Promise<T> {
  const { json, ...rest } = init
  const headers: Record<string, string> = { ...((rest.headers as Record<string, string>) || {}) }
  let body = rest.body
  if (json !== undefined) {
    body = JSON.stringify(json)
    headers['Content-Type'] = 'application/json'
  }

  let resp: Response
  try {
    resp = await fetch(url, { ...rest, body, headers })
  } catch {
    throw new ApiError('无法连接到路由器面板，请检查网络或确认面板进程仍在运行', 0)
  }

  // 后端的业务错误是 {"error": "..."}；框架级错误(如 JSON 格式不对)是纯文本，两种都要能读出来
  const text = await resp.text()
  let data: any = {}
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { error: text.slice(0, 200) }
    }
  }

  if (!resp.ok) {
    // /api/auth/* 自己处理 401(密码错误 / 旧密码错误)，不能因此踢回登录页
    const expired = resp.status === 401 && !url.startsWith('/api/auth/')
    if (expired) unauthorizedHandler?.()
    throw new ApiError(
      // 与统一回调里弹出的提示文字保持一致，notify 会把重复的提示合并成一条
      expired ? '登录已过期，请重新登录' : data?.error || `请求失败 (${resp.status})`,
      resp.status,
      Number(resp.headers.get('Retry-After')) || 0,
    )
  }
  return data as T
}

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
