// Masthead after paradigm3.org: a strip of outlined grid cells in the accent color, a few
// clusters of which fade in and out; still for viewers who prefer reduced motion.
import { useEffect, useRef } from 'react'

const CELL = 40
const INTERVAL = 3000

export function Pattern() {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let cells: { col: number; row: number; alpha: number; target: number }[] = []
    let w = 0
    let h = 0
    let frame = 0

    const color = () => getComputedStyle(canvas).getPropertyValue('--accent').trim() || '#436f7a'
    const layout = () => {
      const dpr = window.devicePixelRatio || 1
      const r = canvas.getBoundingClientRect()
      w = r.width
      h = r.height
      canvas.width = Math.round(w * dpr)
      canvas.height = Math.round(h * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const cols = Math.ceil(w / CELL)
      const rows = Math.floor(h / CELL)
      // Clusters grow down from random top cells, thinning with depth.
      const taken = new Set<string>()
      cells = []
      for (let c = 0; c < Math.max(2, Math.round(w / 220)); c++) {
        const queue: [number, number][] = [[Math.floor(Math.random() * cols), 0]]
        const size = 5 + Math.floor(Math.random() * 6)
        let n = 0
        while (queue.length && n < size) {
          const [x, y] = queue.splice(Math.floor(Math.random() * queue.length), 1)[0]
          const k = `${x},${y}`
          if (taken.has(k) || x < 0 || x >= cols || y < 0 || y >= rows) continue
          taken.add(k)
          cells.push({ col: x, row: y, alpha: 0, target: 0 })
          n++
          for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]]) {
            if (Math.random() < (dy > 0 ? Math.max(0.12, 0.6 - y * 0.16) : 0.78)) queue.push([x + dx, y + dy])
          }
        }
      }
      shuffle()
    }
    const shuffle = () => {
      for (const c of cells) {
        c.target = Math.random() < 0.3 ? 1 : 0
        if (still) c.alpha = c.target
      }
    }
    const draw = () => {
      const col = color()
      ctx.clearRect(0, 0, w, h)
      ctx.strokeStyle = col
      ctx.fillStyle = col
      ctx.lineWidth = 1
      for (const c of cells) {
        const x = c.col * CELL - 1
        const y = c.row * CELL - 1
        if (c.alpha > 0.01) {
          ctx.globalAlpha = c.alpha
          ctx.fillRect(x, y, CELL, CELL)
          ctx.globalAlpha = 1
        }
        ctx.strokeRect(x + 0.5, y + 0.5, CELL, CELL)
      }
    }
    const tick = () => {
      let moving = false
      for (const c of cells) {
        const d = c.target - c.alpha
        if (Math.abs(d) > 0.005) {
          c.alpha += d * 0.08
          moving = true
        } else c.alpha = c.target
      }
      draw()
      frame = moving ? requestAnimationFrame(tick) : 0
    }
    const run = () => {
      if (!frame) frame = requestAnimationFrame(tick)
    }
    layout()
    draw()
    run()
    const timer = still ? 0 : window.setInterval(() => {
      shuffle()
      run()
    }, INTERVAL)
    let resize = 0
    const onResize = () => {
      clearTimeout(resize)
      resize = window.setTimeout(() => {
        layout()
        draw()
        run()
      }, 150)
    }
    window.addEventListener('resize', onResize)
    return () => {
      clearInterval(timer)
      cancelAnimationFrame(frame)
      window.removeEventListener('resize', onResize)
    }
  }, [])
  return <canvas ref={ref} className="pattern" aria-hidden="true" />
}
