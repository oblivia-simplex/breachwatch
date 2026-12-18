// Dashboard state lives in the URL query string so views are shareable.
import { useCallback, useEffect, useState } from 'react'
import { snapshot } from './api'

export const FILTER_KEYS = [
  'from',
  'to',
  'country',
  'sector',
  'initial_access',
  'exploit_timing',
  'actor',
  'attack_type',
  'ai',
  'third_party',
  'campaign',
  'ai_autonomy',
  'ai_role',
  'ai_tool',
  'origin',
  'state',
  'q',
] as const
export type FilterKey = (typeof FILTER_KEYS)[number]
export type Filters = Partial<Record<FilterKey, string>>

// Non-filter UI state that also belongs in the URL.
export type ViewKey = 'sort' | 'order' | 'page' | 'incident'

// A snapshot opened from disk can't rewrite its file:// URL, so its state stays in memory,
// starting from the view it was exported from.
let memory = snapshot ? new URLSearchParams(snapshot.search) : null

function read(): URLSearchParams {
  return new URLSearchParams(memory ?? window.location.search)
}

export function useUrlState() {
  const [params, setParams] = useState(read)

  useEffect(() => {
    const onPop = () => setParams(read())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const update = useCallback((changes: Partial<Record<FilterKey | ViewKey, string | null>>, push = true) => {
    const next = read()
    for (const [k, v] of Object.entries(changes)) {
      if (v === null || v === undefined || v === '') next.delete(k)
      else next.set(k, v)
    }
    // Any filter change resets pagination.
    if (Object.keys(changes).some((k) => (FILTER_KEYS as readonly string[]).includes(k))) next.delete('page')
    const qs = next.toString()
    const url = qs ? `?${qs}` : window.location.pathname
    if (memory) memory = next
    else if (push) window.history.pushState(null, '', url)
    else window.history.replaceState(null, '', url)
    setParams(next)
  }, [])

  const filters: Filters = {}
  for (const k of FILTER_KEYS) {
    const v = params.get(k)
    if (v) filters[k] = v
  }
  return { params, filters, update }
}

/** Query params for the API: filters only, with the default start date applied. */
export function filterParams(filters: Filters, startDate: string): URLSearchParams {
  const p = new URLSearchParams()
  p.set('from', filters.from ?? startDate)
  for (const k of FILTER_KEYS) {
    if (k !== 'from' && filters[k]) p.set(k, filters[k]!)
  }
  return p
}
