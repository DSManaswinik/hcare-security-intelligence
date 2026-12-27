import React, { useState } from 'react'
import { api } from '../api.js'
import { STATUS, THREATS, dateTime, isOpen } from '../format.js'
import { Loadable, PageHead, Risk, useLoad } from '../ui.jsx'

const VIEWS = [
  ['open', 'Needs review', isOpen],
  ['confirmed', 'Confirmed', a => a.status === 'CONFIRMED'],
  ['closed', 'Closed', a => a.status === 'FALSE_POSITIVE' || a.status === 'RESOLVED'],
]

export default function Alerts() {
  const state = useLoad(api.alerts)
  const [view, setView] = useState('open')
  const [threat, setThreat] = useState('')
  const [query, setQuery] = useState('')

  return (
    <>
      <PageHead title="Alerts">
        <button onClick={state.reload}>Refresh</button>
      </PageHead>
      <Loadable state={state}>
        {({ alerts }) => {
          const test = VIEWS.find(v => v[0] === view)[2]
          const rows = alerts
            .filter(test)
            .filter(a => !threat || a.threat_type === threat)
            .filter(a => `${a.affected_user} ${a.affected_user_role}`.toLowerCase().includes(query.toLowerCase()))
            .sort((a, b) => b.risk_score - a.risk_score || b.created_at.localeCompare(a.created_at))
          return (
            <>
              <div className="filters">
                <div className="tabs" role="group" aria-label="Status">
                  {VIEWS.map(([key, label, fn]) => (
                    <button key={key} aria-pressed={view === key} onClick={() => setView(key)}>
                      {label} <span>{alerts.filter(fn).length}</span>
                    </button>
                  ))}
                </div>
                <select aria-label="Type of threat" value={threat} onChange={e => setThreat(e.target.value)}>
                  <option value="">All types</option>
                  {Object.entries(THREATS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                </select>
                <input type="search" placeholder="Find a staff ID or role" aria-label="Find a staff ID or role"
                  value={query} onChange={e => setQuery(e.target.value)} />
              </div>
              {rows.length ? <Table rows={rows} /> : <Empty none={!alerts.length} />}
            </>
          )
        }}
      </Loadable>
    </>
  )
}

function Table({ rows }) {
  return (
    <div className="table-wrap">
      <table className="rows">
        <thead>
          <tr><th>Risk</th><th>What it looks like</th><th>Staff member</th><th>Raised</th><th>Status</th></tr>
        </thead>
        <tbody>
          {rows.map(a => (
            <tr key={a.alert_id} onClick={() => { window.location.hash = `#/alerts/${a.alert_id}` }}>
              <td><Risk level={a.risk_level} score={a.risk_score} /></td>
              <td><a href={`#/alerts/${a.alert_id}`} onClick={e => e.stopPropagation()}>{THREATS[a.threat_type] || a.threat_label}</a></td>
              <td>{a.affected_user} <span className="muted">{a.affected_user_role}</span></td>
              <td className="nowrap">{dateTime(a.created_at)}</td>
              <td className="nowrap">{STATUS[a.status]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Empty({ none }) {
  return (
    <div className="notice">
      {none ? (
        <p>No alerts yet. <a href="#/examples">Run an example</a> to see how one looks, or check a person from the <a href="#/staff">staff list</a>.</p>
      ) : (
        <p>Nothing here matches these filters.</p>
      )}
    </div>
  )
}
