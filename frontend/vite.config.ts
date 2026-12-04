import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

// 开发时把 /api 代理到哪个面板：默认本机 8090；可用环境变量 SX_API 指向别的地址(例如实验室面板)
const api = process.env.SX_API || 'http://127.0.0.1:8090'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2020',
    minify: 'esbuild',
  },
  server: {
    port: 5173,
    proxy: {
      // 必须保持 changeOrigin: false：后端会校验写请求的 Origin 与 Host 一致(防 CSRF)，
      // 而 Vite 对字符串写法的代理默认会把 Host 改成目标地址，导致所有 POST/PUT/DELETE 被拒绝
      '/api': { target: api, changeOrigin: false },
    },
  },
})
