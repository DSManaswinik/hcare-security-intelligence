import React, { useState } from 'react'
import { api } from '../api.js'
import { SCORE_PARTS, STATUS, THREATS, actionText, dateTime, isOpen, signalText } from '../format.js'
import { Loadable, Risk, useLoad } from '../ui.jsx'

export default function AlertDetail({ id }) {
  const state = useLoad(() => api.alert(id), [id])
  return (
    <>
      <a className="back" href="#/alerts">← All alerts</a>
      <Loadable state={state}>{alert => <Detail alert={alert} reload={state.reload} />}</Loadable>
    </>
  )
}

function Detail({ alert, reload }) {
  const incident = alert.full_incident ? JSON.parse(alert.full_incident) : {}
  const primary = (incident.agent_results || []).find(r => r.threat_type === alert.threat_type)
  const others = (incident.agent_results || []).filter(r => r.detected && r !== primary)
  const signals = primary?.signals || []
  const parts = Object.entries(incident.score_breakdown || {})
    .filter(([k, v]) => SCORE_PARTS[k] && v !== 0)
    .sort((a, b) => b[1] - a[1])
  const actions = incident.recommended_actions || alert.recommended_actions

  return (
    <>
      <header className="page-head">
        <div>
          <h1>{THREATS[alert.threat_type] || alert.threat_label}</h1>
          <p className="muted">
            {alert.affected_user}, {alert.affected_user_role} · raised {dateTime(alert.created_at)} · {STATUS[alert.status]}
          </p>
        </div>
        <div className="big-risk"><Risk level={alert.risk_level} score={alert.risk_score} /><small>risk out of 100</small></div>
      </header>

      <div className="detail">
        <div>
          <section>
            <h2>Why this was flagged</h2>
            <ul className="reasons">{signals.map(s => <li key={s.signal}>{signalText(s)}</li>)}</ul>
            {others.length > 0 && (
              <p className="muted">Also partly matches: {others.map(o => THREATS[o.threat_type].toLowerCase()).join(', ')}.</p>
            )}
          </section>

          <section>
            <h2>What happened</h2>
            <ol className="timeline">
              {(incident.correlated_events || []).map((e, i) => (
                <li key={i} className={e.risk_contribution ? 'odd' : ''}>
                  <time>{e.timestamp}</time>
                  <div>{e.description}{e.risk_contribution && <small>{e.risk_contribution}</small>}</div>
                </li>
              ))}
            </ol>
          </section>

          {parts.length > 0 && (
            <details>
              <summary>How the score of {alert.risk_score} was calculated</summary>
              <table className="score">
                <tbody>
                  {parts.map(([k, v]) => (
                    <tr key={k}><th scope="row">{SCORE_PARTS[k]}</th><td>{v > 0 ? '+' : '−'}{Math.abs(v)}</td></tr>
                  ))}
                  <tr className="total"><th scope="row">Total</th><td>{incident.score_breakdown.raw_total}</td></tr>
                </tbody>
              </table>
              <p className="muted">Totals above 80 are compressed towards 100, so the most serious alerts can still be ranked.</p>
            </details>
          )}
        </div>

        <aside>
          <Review alert={alert} reload={reload} />
          <section>
            <h2>Suggested next steps</h2>
            <ul className="steps">{actions.slice(0, 6).map(a => <li key={a}>{actionText(a)}</li>)}</ul>
            <p className="muted">Suggestions only. This system does not change any account.</p>
          </section>
        </aside>
      </div>
    </>
  )
}

function Review({ alert, reload }) {
  const [name, setName] = useState(() => localStorage.getItem('reviewer') || '')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  const decide = async decision => {
    if (!name.trim() || !reason.trim()) {
      setError('Add your name and a short note before saving, so the decision can be audited later.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      localStorage.setItem('reviewer', name.trim())
      await api.decide(alert.alert_id, decision, reason.trim(), name.trim())
      setReason('')
      reload()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const closed = alert.status === 'FALSE_POSITIVE' || alert.status === 'RESOLVED'
  return (
    <section className="review">
      <h2>{isOpen(alert) ? 'Your decision' : 'Decision'}</h2>
      {alert.reviewed_at && (
        <p>
          <b>{STATUS[alert.status]}</b> by {alert.investigator || 'unknown'}, {dateTime(alert.reviewed_at)}
          {alert.decision_reason && <><br />“{alert.decision_reason}”</>}
        </p>
      )}
      {!closed && (
        <>
          <label>Your name<input value={name} onChange={e => setName(e.target.value)} autoComplete="name" /></label>
          <label>{isOpen(alert) ? 'What did you find?' : 'How was it resolved?'}
            <textarea rows="3" value={reason} onChange={e => setReason(e.target.value)} />
          </label>
          {error && <p className="field-error" role="alert">{error}</p>}
          <div className="buttons">
            {isOpen(alert) ? (
              <>
                <button className="primary" disabled={busy} onClick={() => decide('CONFIRMED')}>Confirm threat</button>
                <button disabled={busy} onClick={() => decide('FALSE_POSITIVE')}>False alarm</button>
              </>
            ) : (
              <button className="primary" disabled={busy} onClick={() => decide('RESOLVED')}>Mark resolved</button>
            )}
          </div>
        </>
      )}
    </section>
  )
}
