const BASE = '/api/security'

async function request(method, path, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } }
  if (body !== undefined) opts.body = JSON.stringify(body)
  let r
  try {
    r = await fetch(BASE + path, opts)
  } catch {
    throw new Error('Cannot reach the server. Check that the backend is running on port 8000.')
  }
  if (!r.ok) {
    const detail = await r.json().then(j => j.detail).catch(() => null)
    throw new Error(typeof detail === 'string' ? detail : `The server returned an error (${r.status}).`)
  }
  return r.json()
}

export const api = {
  dashboard: () => request('GET', '/dashboard'),
  alerts: () => request('GET', '/alerts?limit=200'),
  alert: id => request('GET', `/alerts/${id}`),
  decide: (id, decision, reason, investigator) => {
    const path = { CONFIRMED: 'confirm', FALSE_POSITIVE: 'false-positive', RESOLVED: 'resolve' }[decision]
    return request('POST', `/alerts/${id}/${path}`, { decision, reason, investigator })
  },
  users: () => request('GET', '/users'),
  behavior: id => request('GET', `/users/${id}/behavior`),
  analyze: id => request('POST', '/analyze', { user_id: id }),
  model: () => request('GET', '/model'),
  simulate: scenario => request('POST', `/simulate/${scenario}`, {}),
}
