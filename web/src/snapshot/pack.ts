// How a snapshot carries its data packs inside the HTML file: xz-compressed, then written
// seven bits to a character (a sixth smaller than base64) into a <script> element.
import { XzReadableStream } from 'xzwasm'

// A <script>'s text can't hold NUL, CR or "<": those three values are written as À, Á, Â.
const ESCAPED = [0, 13, 60]
const ESCAPE_BASE = 0xc0

/** Bytes as text safe to put inside a <script>, one character per 7 bits. */
export function encode7(bytes: Uint8Array): string {
  const out = new Uint8Array(Math.ceil((bytes.length * 8) / 7))
  let acc = 0
  let bits = 0
  let o = 0
  const put = (v: number) => {
    const esc = ESCAPED.indexOf(v)
    out[o++] = esc < 0 ? v : ESCAPE_BASE + esc
  }
  for (const b of bytes) {
    acc = (acc << 8) | b
    bits += 8
    while (bits >= 7) {
      bits -= 7
      put((acc >> bits) & 127)
    }
    acc &= (1 << bits) - 1
  }
  if (bits) put((acc << (7 - bits)) & 127)
  return new TextDecoder('latin1').decode(out)
}

export function decode7(text: string, length: number): Uint8Array {
  const out = new Uint8Array(length)
  let acc = 0
  let bits = 0
  let o = 0
  for (let i = 0; i < text.length && o < length; i++) {
    const c = text.charCodeAt(i)
    acc = (acc << 7) | (c < ESCAPE_BASE ? c : ESCAPED[c - ESCAPE_BASE])
    bits += 7
    if (bits >= 8) {
      bits -= 8
      out[o++] = (acc >> bits) & 255
      acc &= (1 << bits) - 1
    }
  }
  return out
}

async function unxz(bytes: Uint8Array<ArrayBuffer>): Promise<Blob> {
  const reader = new XzReadableStream(new Blob([bytes]).stream()).getReader()
  const chunks: Uint8Array<ArrayBuffer>[] = []
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    // The decoder reuses its output buffer: copy each chunk before asking for the next.
    chunks.push(value.slice())
  }
  return new Blob(chunks)
}

/** The data pack stored in the page's <script id=...>, removed from the page once read. */
export async function unpack<T>(id: string): Promise<T> {
  const el = document.getElementById(id)
  if (!el) throw new Error(`snapshot data "${id}" is missing from this file`)
  const bytes = decode7(el.textContent ?? '', Number(el.dataset.bytes))
  el.remove()
  return JSON.parse(await (await unxz(bytes as Uint8Array<ArrayBuffer>)).text()) as T
}
