import React, { useEffect, useState } from 'react'
import Alerts from './pages/Alerts.jsx'
import AlertDetail from './pages/AlertDetail.jsx'
import Staff from './pages/Staff.jsx'
import Accuracy from './pages/Accuracy.jsx'
import Examples from './pages/Examples.jsx'

const NAV = [
  ['alerts', 'Alerts'],
  ['staff', 'Staff'],
  ['accuracy', 'Detection accuracy'],
  ['examples', 'Try an example'],
]

const route = () => window.location.hash.replace(/^#\/?/, '').split('/')

export default function App() {
  const [[page, id], setRoute] = useState(route)
  useEffect(() => {
    const on = () => { setRoute(route()); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])

  const current = NAV.some(([k]) => k === page) ? page : 'alerts'
  return (
    <>
      <div className="topbar">
        <a className="brand" href="#/alerts">HCare <span>Access Monitor</span></a>
        <nav aria-label="Main">
          {NAV.map(([key, label]) => (
            <a key={key} href={`#/${key}`} aria-current={current === key ? 'page' : undefined}>{label}</a>
          ))}
        </nav>
      </div>
      <main>
        {current === 'alerts' && (id ? <AlertDetail key={id} id={id} /> : <Alerts />)}
        {current === 'staff' && <Staff />}
        {current === 'accuracy' && <Accuracy />}
        {current === 'examples' && <Examples />}
      </main>
      <footer>Demo system. Staff and patients are fictional, and no response action is carried out.</footer>
    </>
  )
}
