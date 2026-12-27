import React, { useState } from 'react'
import { api } from '../api.js'
import { PageHead } from '../ui.jsx'

const EXAMPLES = [
  ['account-takeover', 'Stolen password', 'Someone signs in as a doctor at 2:37 am from another city, opens patient records and downloads 230 files.'],
  ['insider-threat', 'Sudden spike', 'A nurse who opens about 25 records a day opens 850 in one shift and downloads 180 files.'],
  ['patient-access', 'Browsing other patients', 'A doctor opens hundreds of records at 3 am, mostly for patients assigned to other doctors.'],
  ['data-exfiltration', 'Slow leak', 'An administrator downloads a little more than usual every day for a month.'],
  ['usb-copy', 'Late-night USB copying', 'A nurse comes back at 1:20 am three nights running and copies a few files to a USB drive.'],
  ['normal', 'An ordinary week', 'A doctor sees their own patients during their shift. This should not raise an alert.'],
]

export default function Examples() {
  const [busy, setBusy] = useState(null)
  const [message, setMessage] = useState(null)

  const run = async key => {
    setBusy(key)
    setMessage(null)
    try {
      const { alert } = await api.simulate(key)
      if (alert && alert.risk_score > 0) window.location.hash = `#/alerts/${alert.alert_id}`
      else setMessage({ key, text: 'No alert raised, as expected.' })
    } catch (e) {
      setMessage({ key, text: e.message, error: true })
    } finally {
      setBusy(null)
    }
  }

  return (
    <>
      <PageHead title="Try an example" />
      <p className="lead">Each example generates made-up hospital activity and runs it through the same checks as real logs.</p>
      <ul className="examples">
        {EXAMPLES.map(([key, title, text]) => (
          <li key={key}>
            <div><h2>{title}</h2><p>{text}</p>
              {message?.key === key && <p role="status" className={message.error ? 'field-error' : 'ok'}>{message.text}</p>}
            </div>
            <button disabled={busy !== null} onClick={() => run(key)}>{busy === key ? 'Running…' : 'Run'}</button>
          </li>
        ))}
      </ul>
    </>
  )
}
