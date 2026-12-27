import React, { useState } from 'react'
import { api } from '../api.js'
import { THREATS, num } from '../format.js'
import { Loadable, PageHead, useLoad } from '../ui.jsx'

const hour = h => `${String(h).padStart(2, '0')}:00`

export default function Staff() {
  const state = useLoad(api.users)
  const [results, setResults] = useState({})

  const check = async id => {
    setResults(r => ({ ...r, [id]: { busy: true } }))
    let next
    try {
      const { alert } = await api.analyze(id)
      next = alert && alert.risk_score > 0 ? { alert } : { clear: true }
    } catch (e) {
      next = { error: e.message }
    }
    setResults(r => ({ ...r, [id]: next }))
    state.reload()
  }

  return (
    <>
      <PageHead title="Staff" />
      <p className="lead">Check a person’s last 30 days of recorded activity against their normal working pattern.</p>
      <Loadable state={state}>
        {({ users }) => (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Staff member</th><th>Shift</th><th className="r">Records a day</th>
                  <th className="r">Events logged</th><th className="r">Open alerts</th><th>Check</th>
                </tr>
              </thead>
              <tbody>
                {users.map(u => (
                  <tr key={u.user_id}>
                    <td><b>{u.name}</b><br /><span className="muted">{u.user_id} · {u.role}, {u.department}</span></td>
                    <td className="nowrap">{hour(u.hours[0])}–{hour(u.hours[1])}</td>
                    <td className="r">about {num(u.avg_records_per_day)}</td>
                    <td className="r">{num(u.total_events)}</td>
                    <td className="r">{u.open_alerts}</td>
                    <td>
                      {u.total_events ? (
                        <button disabled={results[u.user_id]?.busy} onClick={() => check(u.user_id)}>
                          {results[u.user_id]?.busy ? 'Checking…' : 'Check activity'}
                        </button>
                      ) : <span className="muted">No activity yet</span>}
                      <Result r={results[u.user_id]} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Loadable>
    </>
  )
}

function Result({ r }) {
  if (!r || r.busy) return null
  return (
    <div className="result" role="status">
      {r.error && <span className="field-error">{r.error}</span>}
      {r.clear && 'Nothing unusual found'}
      {r.alert && <a href={`#/alerts/${r.alert.alert_id}`}>{THREATS[r.alert.threat_type]}, risk {r.alert.risk_score}</a>}
    </div>
  )
}
