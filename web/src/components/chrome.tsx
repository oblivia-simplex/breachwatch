// Shared chart chrome: card container with table-view toggle, tooltip, width hook.
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react'

export function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [])
  return [ref, width]
}

interface TooltipState {
  x: number
  y: number
  content: ReactNode
}

const TooltipCtx = createContext<{
  show: (x: number, y: number, content: ReactNode) => void
  hide: () => void
}>({ show: () => {}, hide: () => {} })

export function TooltipProvider({ children }: { children: ReactNode }) {
  const [tip, setTip] = useState<TooltipState | null>(null)
  const show = useCallback((x: number, y: number, content: ReactNode) => setTip({ x, y, content }), [])
  const hide = useCallback(() => setTip(null), [])
  // Keep the tooltip inside the viewport.
  const left = tip ? Math.min(tip.x + 14, window.innerWidth - 290) : 0
  const top = tip ? Math.min(tip.y + 14, window.innerHeight - 120) : 0
  return (
    <TooltipCtx.Provider value={{ show, hide }}>
      {children}
      {tip && (
        <div className="tooltip" role="status" style={{ left, top }}>
          {tip.content}
        </div>
      )}
    </TooltipCtx.Provider>
  )
}

/** Handlers that show a tooltip on pointer hover and on keyboard focus. */
export function useTip() {
  const { show, hide } = useContext(TooltipCtx)
  return (content: () => ReactNode) => ({
    onPointerMove: (e: React.PointerEvent) => show(e.clientX, e.clientY, content()),
    onPointerLeave: hide,
    onFocus: (e: React.FocusEvent) => {
      const r = (e.currentTarget as Element).getBoundingClientRect()
      show(r.left + r.width / 2, r.top + r.height / 2, content())
    },
    onBlur: hide,
  })
}

export function TipBody({ title, rows }: { title: string; rows: { value: string; label: string; color?: string }[] }) {
  return (
    <>
      <div className="tt-title">{title}</div>
      {rows.map((r, i) => (
        <div className="tt-row" key={i}>
          {r.color && <span className="tt-key" style={{ background: r.color }} />}
          <strong>{r.value}</strong>
          <span className="tt-muted">{r.label}</span>
        </div>
      ))}
    </>
  )
}

export interface Column {
  key: string
  label: string
  num?: boolean
}

/** A chart card. Every chart has a table-view twin, toggled from the header. */
export function ChartCard({
  id,
  title,
  caption,
  className = '',
  stale,
  table,
  children,
}: {
  id?: string
  title: string
  caption?: ReactNode
  className?: string
  stale?: boolean
  table?: { columns: Column[]; rows: Record<string, ReactNode>[] }
  children: ReactNode
}) {
  const [asTable, setAsTable] = useState(false)
  return (
    <section id={id} className={`card ${className} ${stale ? 'stale' : ''}`} aria-busy={stale}>
      <div className="card-head">
        <div>
          <h2>{title}</h2>
          {caption && <div className="caption">{caption}</div>}
        </div>
        {table && (
          <button className="btn link" onClick={() => setAsTable(!asTable)} aria-pressed={asTable}>
            {asTable ? 'Chart' : 'Table'}
          </button>
        )}
      </div>
      {asTable && table ? <DataTable {...table} /> : children}
    </section>
  )
}

export function DataTable({ columns, rows }: { columns: Column[]; rows: Record<string, ReactNode>[] }) {
  return (
    <div className="table-scroll" style={{ maxHeight: 360 }}>
      <table className="data">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={c.num ? 'num' : ''}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c.key} className={c.num ? 'num' : ''}>
                  {r[c.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
