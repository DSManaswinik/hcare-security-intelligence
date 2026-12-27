import React, { useCallback, useEffect, useState } from 'react'

export function useLoad(fn, deps = []) {
  const [state, setState] = useState({ data: null, error: null })
  const load = useCallback(() => {
    let live = true
    fn().then(
      data => live && setState({ data, error: null }),
      e => live && setState({ data: null, error: e.message })
    )
    return () => { live = false }
  }, deps)
  useEffect(load, [load])
  return { ...state, reload: load }
}

export function Risk({ level, score }) {
  const l = (level || 'LOW').toLowerCase()
  return (
    <span className="risk">
      <span className={`risk-dot ${l}`} aria-hidden="true" />
      <b>{score}</b> {l[0].toUpperCase() + l.slice(1)}
    </span>
  )
}

export function Loadable({ state, children }) {
  if (state.error) {
    return (
      <div className="notice error" role="alert">
        <p>{state.error}</p>
        <button onClick={state.reload}>Try again</button>
      </div>
    )
  }
  if (!state.data) return <p className="muted" aria-busy="true">Loading…</p>
  return children(state.data)
}

export function PageHead({ title, children }) {
  return (
    <header className="page-head">
      <h1>{title}</h1>
      {children}
    </header>
  )
}
