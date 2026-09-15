export default function Badge({ status }) {
  if (!status) return null
  const s = String(status).toUpperCase()
  return <span className={`badge badge-${s}`}>{s}</span>
}