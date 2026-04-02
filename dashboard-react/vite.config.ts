import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // Proxy all /api/* calls to the FastAPI backend in dev
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
      '/redteam': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
      '/intercept': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})
