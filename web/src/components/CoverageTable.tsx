import type { CoverageRow } from '../api'
import { full, sourceLabel } from '../format'

/** Source × year counts as a plain table: exact numbers matter more than shape here. */
export function CoverageTable({ rows }: { rows: CoverageRow[] }) {
  if (!rows.length) return <div className="empty">No coverage data</div>
  const years = [...new Set(rows.map((r) => r.year))].sort()
  const sources = [...new Set(rows.map((r) => r.source))].sort()
  const count = new Map(rows.map((r) => [`${r.source}|${r.year}`, r.records]))
  return (
    <div className="table-scroll">
      <table className="data">
        <thead>
          <tr>
            <th>Source</th>
            {years.map((y) => (
              <th key={y} className="num">
                {y}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sources.map((s) => (
            <tr key={s}>
              <td>{sourceLabel(s)}</td>
              {years.map((y) => (
                <td key={y} className="num">
                  {count.has(`${s}|${y}`) ? full(count.get(`${s}|${y}`)!) : '—'}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
