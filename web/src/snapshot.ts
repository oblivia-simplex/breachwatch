// Export the dashboard as one self-contained HTML file: the built script and styles, the
// fonts as data URLs, and every API response loaded so far, so the page renders offline
// exactly as it looked, with charts, tooltips and zoom still working.
import { api, recorded, snapshot, type Page } from './api'

const FONT_SUBSETS = ['latin', 'latin-ext']
// Incident details are fetched on click; include the ones on the current page.
const MAX_DETAILS = 100

async function text(url: string): Promise<string> {
  const res = await fetch(url)
  if (!res.ok) throw new Error(`${res.status} for ${url}`)
  return res.text()
}

async function dataUrl(url: string): Promise<string> {
  const res = await fetch(url)
  if (!res.ok) throw new Error(`${res.status} for ${url}`)
  const blob = await res.blob()
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(r.result as string)
    r.onerror = () => reject(r.error)
    r.readAsDataURL(blob)
  })
}

// Google Fonts CSS lists one @font-face per unicode subset, each preceded by "/* subset */".
async function fontCss(href: string): Promise<string> {
  const css = await text(href)
  const blocks = css.split(/(?=\/\* [\w-]+ \*\/)/).filter((b) => FONT_SUBSETS.some((s) => b.startsWith(`/* ${s} */`)))
  return (
    await Promise.all(
      blocks.map(async (b) => {
        let out = b
        for (const [, u] of b.matchAll(/url\((https:[^)]+)\)/g)) out = out.replace(u, await dataUrl(u))
        return out
      }),
    )
  ).join('')
}

async function styles(): Promise<string> {
  const parts: string[] = []
  for (const el of document.querySelectorAll<HTMLLinkElement | HTMLStyleElement>('link[rel="stylesheet"], style')) {
    if (el instanceof HTMLStyleElement) parts.push(el.textContent ?? '')
    else if (el.href.startsWith('https://fonts.googleapis.com/')) parts.push(await fontCss(el.href))
    else parts.push(await text(el.href))
  }
  return parts.join('\n')
}

async function prefetchDetails() {
  const ids = new Set<string>()
  for (const [url, data] of recorded) {
    if (url.startsWith('/api/incidents') && !url.startsWith('/api/incidents/')) (data as Page).items.forEach((i) => ids.add(i.id))
  }
  await Promise.all([...ids].slice(0, MAX_DETAILS).map((id) => api.incident(id).catch(() => null)))
}

// Inline <script> content must not close the element early.
const inlineJson = (v: unknown) => JSON.stringify(v).replace(/</g, '\\u003c')
const inlineJs = (js: string) => js.replace(/<\/script/gi, '<\\/script')
const escapeHtml = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)

export const canExport = !snapshot && !import.meta.env.DEV

export async function exportSnapshot(): Promise<void> {
  const script = document.querySelector<HTMLScriptElement>('script[type="module"][src]')
  if (!script) throw new Error('No built script to embed')
  await prefetchDetails()
  const [js, css, icon] = await Promise.all([
    text(script.src),
    styles(),
    dataUrl('/favicon.svg').catch(() => ''),
  ])
  const created = new Date().toISOString()
  const data = {
    created,
    source: window.location.origin,
    search: window.location.search.replace(/^\?/, ''),
    responses: Object.fromEntries(recorded),
  }
  const title = `Breachcomber snapshot ${created.slice(0, 10)}`
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
${icon ? `<link rel="icon" href="${icon}" />` : ''}
<title>${escapeHtml(title)}</title>
<style>${css}</style>
</head>
<body>
<div id="root"></div>
<script>window.__BREACHCOMBER_SNAPSHOT__ = ${inlineJson(data)}</script>
<script type="module">${inlineJs(js)}</script>
</body>
</html>
`
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }))
  a.download = `breachcomber-snapshot-${created.slice(0, 16).replace(/[T:]/g, '-')}.html`
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000)
}
