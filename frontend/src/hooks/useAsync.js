import { useCallback, useEffect, useRef, useState } from 'react'

/** Runs an async loader on mount (and when deps change). */
export function useAsync(loader, deps = []) {
  const [state, setState] = useState({ data: null, error: '', loading: true })
  const alive = useRef(true)
  const run = useCallback(() => {
    setState((s) => ({ ...s, loading: true, error: '' }))
    return loader()
      .then((data) => alive.current && setState({ data, error: '', loading: false }))
      .catch((e) => alive.current && setState({ data: null, error: e.message || 'Something went wrong.', loading: false }))
  }, deps) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { alive.current = true; run(); return () => { alive.current = false } }, [run])
  return { ...state, reload: run }
}

export function useDebounced(value, ms = 350) {
  const [v, setV] = useState(value)
  useEffect(() => { const t = setTimeout(() => setV(value), ms); return () => clearTimeout(t) }, [value, ms])
  return v
}
