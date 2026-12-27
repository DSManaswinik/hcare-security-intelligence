import React from 'react'
import { api } from '../api.js'
import { THREATS, num } from '../format.js'
import { Loadable, PageHead, useLoad } from '../ui.jsx'

const pct = x => `${Math.round(x * 100)}%`

export default function Accuracy() {
  const state = useLoad(api.model)
  return (
    <div className="accuracy">
      <PageHead title="Detection accuracy" />
      <Loadable state={state}>{r => <Report cert={r.cert} hospital={r.hospital} />}</Loadable>
    </div>
  )
}

function Report({ cert, hospital }) {
  const best = cert.results['Trained model']
  const threats = [...new Set(hospital.attacks.map(a => a.threat))]
  const strengths = [...new Set(hospital.attacks.map(a => a.strength))]
  return (
    <>
      <p className="headline">
        On a public research dataset, the insider threat model caught {best.insiders_caught} of {best.insiders_total} insider
        accounts it had never seen before.
      </p>

      <section>
        <h2>Insiders caught, by method</h2>
        <p className="muted">
          {cert.dataset}: {num(cert.people)} office workers over 17 months. The dataset is synthetic, made by Carnegie
          Mellon University for this kind of research.
        </p>
        <div className="bars">
          {Object.entries(cert.results).map(([name, m]) => (
            <React.Fragment key={name}>
              <span>{name}</span>
              <span className="track" title={`${name}: ${m.insiders_caught} of ${m.insiders_total}`}>
                <span className="fill" style={{ width: `${(m.insiders_caught / m.insiders_total) * 85}%` }} />
                {m.insiders_caught}
              </span>
            </React.Fragment>
          ))}
        </div>
      </section>

      <section>
        <h2>The cost: false alarms</h2>
        <p>
          The trained model flagged {num(best.days_flagged)} days out of {num(cert.person_days)}. Of those,{' '}
          {num(best.days_flagged_correct)} ({pct(best.day_precision)}) were real insider activity, so more than half of
          its flags are wrong. It flagged {best.normal_people_flagged} of {num(best.normal_people_total)} innocent people
          at least once during the test. That is why it only supports an alert and never raises one alone.
        </p>
      </section>

      <section>
        <h2>The full system on simulated hospital staff</h2>
        <p>
          Attacks were added to a normal month of work at three strengths. Out of {num(hospital.normal_months)} months
          with no attack, {hospital.false_alarms} raised a false alarm.
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Attacks detected</th>{strengths.map(s => <th key={s} className="r">{s[0].toUpperCase() + s.slice(1)}</th>)}</tr>
            </thead>
            <tbody>
              {threats.map(t => (
                <tr key={t}>
                  <th scope="row">{THREATS[t]}</th>
                  {strengths.map(s => {
                    const a = hospital.attacks.find(x => x.threat === t && x.strength === s)
                    return <td key={s} className="r">{a.detected} of {a.cases}</td>
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2>What this does not prove</h2>
        <p>
          Nothing here was tested on real hospital logs, because none are public. The hospital figures show that the system
          works as designed on simulated staff. Before real use, it needs tuning and testing on a hospital’s own logs.
        </p>
      </section>
    </>
  )
}
