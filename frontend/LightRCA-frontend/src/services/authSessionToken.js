// The CSRF token is intentionally held only in this module's memory.
let csrfToken = null

export function setCsrfToken(value) {
  csrfToken = typeof value === 'string' && value ? value : null
}

export function getCsrfToken() {
  return csrfToken
}

export function clearCsrfToken() {
  csrfToken = null
}
