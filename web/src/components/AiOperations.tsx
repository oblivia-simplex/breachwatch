import { useEffect, useState } from 'react'
import { api, type AiOperation } from '../api'
import { full, label } from '../format'

const GRADES = ['CONFIRMED', 'STRONG', 'SUSPECTED'] as const
const SHOWN = 12

/** The hackingincidents.ai ledger: mostly campaigns, so listed rather than counted as incidents. */
export function AiOperations({ from, to, onOpen }: { from: string; to?: string; onOpen: (id: string) => void }) {
  const [rows, setRows] = useState<AiOperation[] | null>(null)
  const [all, setAll] = useState(false)
  useEffect(() => {
    const p = new URLSearchParams({ from })
    if (to) p.set('to', to)
    const ctl = new AbortController()
    api.aiOperations(p, ctl.signal).then(setRows, () => ctl.signal.aborted || setRows([]))
    return () => ctl.abort()
  }, [from, to])

  if (!rows) return <div className="empty">Loading…</div>
  if (!rows.length) return <div className="empty">No AI-involved operations in this period</div>
  const count = (g: string) => rows.filter((r) => r.confidence === g).length
  const autonomous = rows.filter((r) => r.autonomy !== 'assist').length
  return (
    <>
      <p className="summary-line">
        {full(rows.length)} operations: {GRADES.map((g) => `${full(count(g))} ${g.toLowerCase()}`).join(', ')}.{' '}
        In {full(autonomous)} the AI acted semi-autonomously or autonomously.
      </p>
      <div className="table-scroll">
        <table className="data">
          <thead>
            <tr>
              <th>Date</th>
              <th>Operation</th>
              <th>Actor</th>
              <th>AI role</th>
              <th>Autonomy</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {(all ? rows : rows.slice(0, SHOWN)).map((r) => (
              <tr key={r.id}>
                <td>{r.date}</td>
                <td>
                  <a href={r.url} target="_blank" rel="noreferrer">
                    {r.title}
                  </a>
                  {r.incident_id && (
                    <>
                      {' '}
                      <button className="link" onClick={() => onOpen(r.incident_id!)}>
                        incident ›
                      </button>
                    </>
                  )}
                </td>
                <td>{r.actor}</td>
                <td>{r.ai_role.map(label).join(', ')}</td>
                <td>{label(r.autonomy)}</td>
                <td>{label(r.confidence.toLowerCase())}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > SHOWN && (
        <button className="link" onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `Show all ${full(rows.length)}`}
        </button>
      )}
    </>
  )
}
