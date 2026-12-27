export const THREATS = {
  ACCOUNT_TAKEOVER: 'Account takeover',
  INSIDER_THREAT: 'Insider misuse',
  ABNORMAL_PATIENT_ACCESS: 'Unusual patient access',
  DATA_EXFILTRATION: 'Bulk data transfer',
  SLOW_DATA_EXFILTRATION: 'Slow data leak',
}

export const STATUS = {
  NEW: 'Needs review',
  UNDER_REVIEW: 'In review',
  CONFIRMED: 'Confirmed',
  FALSE_POSITIVE: 'False alarm',
  RESOLVED: 'Resolved',
}

const ACTIONS = {
  MONITOR: 'Keep monitoring',
  INCREASE_MONITORING: 'Monitor this person more closely',
  STEP_UP_MFA: 'Require a second sign-in factor',
  VERIFY_IDENTITY: 'Call the staff member to verify their identity',
  REQUIRE_REAUTHENTICATION: 'Ask the user to sign in again',
  RESTRICT_SENSITIVE_OPERATIONS: 'Limit access to sensitive records',
  RESTRICT_BULK_DOWNLOADS: 'Block bulk downloads',
  ALERT_SECURITY_TEAM: 'Notify the security team',
  BLOCK_ACCOUNT_TEMPORARILY: 'Suspend the account during the investigation',
  REVOKE_ACTIVE_SESSIONS: 'Sign the user out everywhere',
  CREATE_INCIDENT: 'Open an incident record',
  ESCALATE_TO_CISO: 'Escalate to the head of security',
  NOTIFY_COMPLIANCE: 'Notify the compliance team',
  PRESERVE_EVIDENCE: 'Preserve the access logs',
  HUMAN_REVIEW: 'Speak to the department head',
}
export const actionText = a => ACTIONS[a] || a.replaceAll('_', ' ').toLowerCase()

export const num = n => Math.round(n).toLocaleString('en-IN')
const mb = b => (b >= 1e6 ? `${(b / 1e6).toFixed(b >= 1e7 ? 0 : 1)} MB` : `${num(b / 1000)} KB`)

// One plain sentence per signal: what was seen, and what it was compared with.
const SIGNALS = {
  new_device: s => `Used a device not registered to them (${(s.observed_devices || []).join(', ')})`,
  new_location: s => `Signed in from ${(s.observed_locations || []).join(', ')}; they normally work from ${s.normal_location}`,
  unusual_login_time: s => `Signed in at about ${String(s.login_hour).padStart(2, '0')}:00, in the middle of the night`,
  multiple_failed_logins: s => `${s.count} failed sign-ins`,
  sensitive_patient_access: s => `Opened records ${s.unassigned_accesses} times for patients not assigned to them`,
  large_download: s => `Downloaded ${num(s.total_files)} files in one day`,
  rapid_sequential_access: s => `Opened ${num(s.max_accesses_in_30_min)} records within 30 minutes`,
  high_records_deviation: s => `Opened ${num(s.actual)} records in one day; their average is ${num(s.baseline_per_day)}`,
  bulk_record_access: s => `Opened ${num(s.max_session_records)} records in a single session`,
  high_byte_transfer: s => `Transferred ${mb(s.total_bytes)} in one day`,
  after_hours_access: s => `Opened records ${num(s.after_hours_count)} times outside their ${s.normal_window} shift`,
  unrelated_patient_access: s => `Viewed ${num(s.unrelated_count)} patients who are not assigned to them`,
  high_volume_access: s => `Viewed ${num(s.unique_patients)} patients in one day; their average is ${num(s.baseline_per_day)}`,
  bulk_patient_access: s => `Viewed ${num(s.max_session_patients)} patients in a single session`,
  unusual_device: s => `Never used their own device (${s.normal_device}) in this period`,
  records_fast_exfiltration: s => `Pulled ${num(s.total_records)} records in one day`,
  bytes_fast_exfiltration: s => `Moved ${mb(s.total_bytes)} in one day`,
  slow_cumulative_exfiltration: s =>
    `Downloaded far more than usual on ${s.slow_days_count} separate days, ${mb(s.cumulative_bytes)} in total`,
  repeated_small_downloads: () => 'Kept each download small enough to look routine',
  after_hours_usb: s => `Connected a USB drive ${s.count} times outside their shift`,
  usb_model_match: () => 'Matches the pattern of insider cases the USB model was trained on',
  high_bytes_per_session: s => `Transferred ${mb(s.max_session_bytes)} in one session`,
}
export const signalText = s =>
  SIGNALS[s.signal] ? SIGNALS[s.signal](s) : s.signal.replaceAll('_', ' ')

export const SCORE_PARTS = {
  severity_base: 'Severity of the pattern',
  evidence: 'Strength of evidence',
  confidence: 'Detector confidence',
  behavior_deviation: 'Difference from their normal behaviour',
  correlation: 'Events that fit together',
  anomaly: 'Machine learning score',
  data_sensitivity: 'Sensitivity of the data',
  privilege: 'Access level of the account',
  additional_threats: 'Other detectors that also fired',
}

// Alert times are stored in UTC without a suffix
const utc = s => new Date(/[zZ]|[+-]\d\d:\d\d$/.test(s) ? s : s + 'Z')
export const dateTime = s =>
  s ? utc(s).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' }) : '–'

export const isOpen = a => a.status === 'NEW' || a.status === 'UNDER_REVIEW'
