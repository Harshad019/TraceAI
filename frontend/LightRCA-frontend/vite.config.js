import { readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'

const projectDirectory = resolve(dirname(fileURLToPath(import.meta.url)))

function externalTlsMaterial() {
  const certPath = process.env.LIGHTRCA_HTTPS_CERT_FILE
  const keyPath = process.env.LIGHTRCA_HTTPS_KEY_FILE
  if (!certPath || !keyPath) {
    throw new Error('Vite HTTPS requires LIGHTRCA_HTTPS_CERT_FILE and LIGHTRCA_HTTPS_KEY_FILE; refusing HTTP fallback.')
  }

  function readExternalFile(value, label) {
    if (!isAbsolute(value)) throw new Error(`${label} must be an absolute path outside the project.`)
    const path = resolve(value)
    const relativePath = relative(projectDirectory, path)
    if (relativePath === '' || (!relativePath.startsWith(`..${sep}`) && relativePath !== '..' && !isAbsolute(relativePath))) {
      throw new Error(`${label} must be stored outside the project repository.`)
    }
    if (!statSync(path).isFile()) throw new Error(`${label} must refer to a file.`)
    return readFileSync(path)
  }

  return {
    cert: readExternalFile(certPath, 'LIGHTRCA_HTTPS_CERT_FILE'),
    key: readExternalFile(keyPath, 'LIGHTRCA_HTTPS_KEY_FILE'),
  }
}

export default defineConfig(({ command }) => {
  // Keep Vite from loading project .env files. Demo settings must be process-scoped.
  const https = command === 'serve' ? externalTlsMaterial() : undefined
  return {
    envDir: false,
    server: command === 'serve' ? {
      host: 'localhost',
      port: 5173,
      strictPort: true,
      https,
    } : undefined,
    preview: command === 'serve' ? {
      host: 'localhost',
      port: 5173,
      strictPort: true,
      https,
    } : undefined,
  }
})
