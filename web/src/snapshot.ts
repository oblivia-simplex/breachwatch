// Export the dashboard as one self-contained HTML file that works offline: the built script
// and styles, the fonts as data URLs, and the whole dataset as two compressed packs, which
// the page queries itself (snapshot/engine.ts) in place of the server.
import { snapshot } from './api'
import { encode7 } from './snapshot/pack'

const FONT_SUBSETS = ['latin', 'latin-ext']

async function load(url: string): Promise<Response> {
  const res = await fetch(url)
  if (!res.ok) throw new Error(`${res.status} for ${url}`)
  return res
}

const text = async (url: string) => (await load(url)).text()

async function dataUrl(url: string): Promise<string> {
  const blob = await (await load(url)).blob()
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
  // A variable font is listed once per weight asked for, each time with the same file:
  // fold those into one face covering the range, so the file is embedded once.
  const WEIGHT = /font-weight:\s*(\d+);/
  const faces = new Map<string, { css: string; weights: number[] }>()
  for (const b of blocks) {
    const key = b.replace(WEIGHT, '')
    const weight = Number(WEIGHT.exec(b)?.[1] ?? 400)
    if (faces.has(key)) faces.get(key)!.weights.push(weight)
    else faces.set(key, { css: b, weights: [weight] })
  }
  return (
    await Promise.all(
      [...faces.values()].map(async ({ css: b, weights }) => {
        let out = weights.length > 1 ? b.replace(WEIGHT, `font-weight: ${Math.min(...weights)} ${Math.max(...weights)};`) : b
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

/** Bytes as an element the page reads back (snapshot/pack.ts). */
const embed = (id: string, bytes: Uint8Array) =>
  `<script type="application/octet-stream" id="${id}" data-bytes="${bytes.length}">${encode7(bytes)}</script>`

/** The server's two data packs (src/breachcomber/offline.py), from the same build. */
async function packs(): Promise<string[]> {
  for (let attempt = 0; ; attempt++) {
    const parts = await Promise.all(
      ['core', 'details'].map(async (part) => {
        const res = await fetch(`/api/snapshot/${part}`, { cache: 'no-store' })
        if (!res.ok) throw new Error(`${res.status} for the ${part} data`)
        return { stamp: res.headers.get('X-Snapshot-Stamp'), html: embed(`bc-${part}`, new Uint8Array(await res.arrayBuffer())) }
      }),
    )
    // The data can be rebuilt between the two requests; ask again until they match.
    if (parts[0].stamp === parts[1].stamp) return parts.map((p) => p.html)
    if (attempt === 2) throw new Error('the data kept changing during the export; try again')
  }
}

/** The dashboard's own script, gzipped. BOOT below unpacks and runs it. */
async function app(src: string): Promise<string> {
  const gz = (await load(src)).body!.pipeThrough(new CompressionStream('gzip'))
  return embed('bc-app', new Uint8Array(await new Response(gz).arrayBuffer()))
}

// decode7 from snapshot/pack.ts again, since this runs before any of the app's code exists.
const BOOT = `(async () => {
  const el = document.getElementById('bc-app'), t = el.textContent, n = +el.dataset.bytes, out = new Uint8Array(n)
  let acc = 0, bits = 0, o = 0
  for (let i = 0; i < t.length && o < n; i++) {
    const c = t.charCodeAt(i)
    acc = (acc << 7) | (c < 192 ? c : [0, 13, 60][c - 192])
    bits += 7
    if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 255; acc &= (1 << bits) - 1 }
  }
  const s = document.createElement('script')
  s.type = 'module'
  s.textContent = await new Response(new Blob([out]).stream().pipeThrough(new DecompressionStream('gzip'))).text()
  el.replaceWith(s)
})()`

// Inline <script> content must not close the element early.
const inlineJson = (v: unknown) => JSON.stringify(v).replace(/</g, '\\u003c')
const escapeHtml = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)

export const canExport = !snapshot && !import.meta.env.DEV

export async function exportSnapshot(): Promise<void> {
  const script = document.querySelector<HTMLScriptElement>('script[type="module"][src]')
  if (!script) throw new Error('No built script to embed')
  const [js, css, icon, [core, details]] = await Promise.all([app(script.src), styles(), dataUrl('/favicon.svg').catch(() => ''), packs()])
  const created = new Date().toISOString()
  const data = { created, search: window.location.search.replace(/^\?/, '') }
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
${core}
${details}
${js}
<script>${BOOT}</script>
</body>
</html>
`
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }))
  a.download = `breachcomber-snapshot-${created.slice(0, 16).replace(/[T:]/g, '-')}.html`
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000)
}
