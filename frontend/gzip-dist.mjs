// 构建后处理：把 dist 里的文本资源预压缩成 .gz，并删除原文件(只内嵌 .gz，二进制更小)。
// 后端 serve_spa 对支持 gzip 的浏览器直接返回 .gz；对不支持的客户端现场解压，所以只保留 .gz 是安全的。
// 设置环境变量 KEEP_RAW=1 可以保留原文件(调试用)。
import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'

const keepRaw = process.env.KEEP_RAW === '1'
const rows = []
let rawTotal = 0
let gzTotal = 0

function walk(dir) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) {
      walk(full)
    } else if (/\.(html|js|css|svg|json)$/.test(name)) {
      const raw = readFileSync(full)
      const gz = gzipSync(raw, { level: 9 })
      writeFileSync(`${full}.gz`, gz)
      if (!keepRaw) rmSync(full)
      rawTotal += raw.length
      gzTotal += gz.length
      rows.push(`  ${full.replace(/\\/g, '/')}  ${(raw.length / 1024).toFixed(1)} KB -> ${(gz.length / 1024).toFixed(1)} KB (gzip)`)
    }
  }
}

walk('./dist')
console.log(rows.join('\n'))
console.log(
  `[gzip-dist] 共 ${(rawTotal / 1024).toFixed(1)} KB -> ${(gzTotal / 1024).toFixed(1)} KB（内嵌进二进制的体积）${keepRaw ? '，已保留原文件' : '，已删除原文件'}`,
)
// 路由器二进制有 4.5 MB 的体积预算：前端超过 150 KB 就该检查是不是误引了大依赖
if (gzTotal > 150 * 1024) {
  console.warn('[gzip-dist] 警告：前端内嵌体积超过 150 KB 预算，请检查依赖')
}
