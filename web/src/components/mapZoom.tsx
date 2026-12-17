// Zoom and pan for the SVG maps: +/−/reset buttons, Ctrl/⌘+wheel (and trackpad pinch,
// which arrives as a ctrl-wheel), drag to pan. Plain wheel scrolls the page as usual.
// A drag never counts as a click on the country or arc under the pointer.
import { useCallback, useEffect, useRef, useState } from 'react'

const MAX_K = 12

interface View {
  k: number
  x: number
  y: number
}

export function useMapZoom(width: number, height: number) {
  const [view, setView] = useState<View>({ k: 1, x: 0, y: 0 })
  const svgRef = useRef<SVGSVGElement>(null)
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null)
  const suppressClick = useRef(false)

  // Keep the map covering the frame: no panning past its edges.
  const clamp = useCallback(
    (v: View): View => {
      const k = Math.min(MAX_K, Math.max(1, v.k))
      return { k, x: Math.min(0, Math.max(width - width * k, v.x)), y: Math.min(0, Math.max(height - height * k, v.y)) }
    },
    [width, height],
  )

  /** Zoom by `factor` keeping the point (px, py) in frame coordinates fixed. */
  const zoomAt = useCallback(
    (factor: number, px = width / 2, py = height / 2) =>
      setView((v) => {
        const k = Math.min(MAX_K, Math.max(1, v.k * factor))
        const f = k / v.k
        return clamp({ k, x: px - (px - v.x) * f, y: py - (py - v.y) * f })
      }),
    [clamp, width, height],
  )

  // React's wheel handler is passive, so preventDefault (to stop the page zooming) needs a native listener.
  useEffect(() => {
    const svg = svgRef.current
    if (!svg) return
    const onWheel = (e: WheelEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return
      e.preventDefault()
      const r = svg.getBoundingClientRect()
      zoomAt(Math.exp(-e.deltaY * 0.01), e.clientX - r.left, e.clientY - r.top)
    }
    svg.addEventListener('wheel', onWheel, { passive: false })
    return () => svg.removeEventListener('wheel', onWheel)
  }, [zoomAt])

  // Reframe when the map is resized.
  useEffect(() => setView({ k: 1, x: 0, y: 0 }), [width, height])

  const svgProps = {
    ref: svgRef,
    style: { cursor: view.k > 1 ? (drag.current?.moved ? 'grabbing' : 'grab') : undefined, touchAction: view.k > 1 ? 'none' : 'auto' },
    onPointerDown: (e: React.PointerEvent<SVGSVGElement>) => {
      if (view.k === 1) return
      drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }
    },
    onPointerMove: (e: React.PointerEvent<SVGSVGElement>) => {
      const d = drag.current
      if (!d) return
      const dx = e.clientX - d.x
      const dy = e.clientY - d.y
      if (!d.moved && Math.hypot(dx, dy) < 4) return
      if (!d.moved) e.currentTarget.setPointerCapture(e.pointerId)
      d.moved = true
      setView((v) => clamp({ ...v, x: d.vx + dx, y: d.vy + dy }))
    },
    onPointerUp: () => {
      suppressClick.current = !!drag.current?.moved
      drag.current = null
    },
    // Swallow the click that ends a drag, before it reaches a country or arc.
    onClickCapture: (e: React.MouseEvent) => {
      if (suppressClick.current) {
        e.stopPropagation()
        suppressClick.current = false
      }
    },
  }

  const controls = (
    <div className="map-zoom" role="group" aria-label="Map zoom">
      <button type="button" className="btn small" onClick={() => zoomAt(1.6)} aria-label="Zoom in" disabled={view.k >= MAX_K}>
        +
      </button>
      <button type="button" className="btn small" onClick={() => zoomAt(1 / 1.6)} aria-label="Zoom out" disabled={view.k <= 1}>
        −
      </button>
      <button type="button" className="btn small" onClick={() => setView({ k: 1, x: 0, y: 0 })} disabled={view.k === 1}>
        Reset
      </button>
      <span className="muted">Ctrl/⌘ + scroll to zoom · drag to pan</span>
    </div>
  )

  return { transform: `translate(${view.x},${view.y}) scale(${view.k})`, k: view.k, svgProps, controls }
}
