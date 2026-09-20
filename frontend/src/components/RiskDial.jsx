import { RISK_COLORS } from '../utils/api.js'

export default function RiskDial({ riskClass, confidence, size = 150, scoreLabel = 'confidence' }) {
  const color = RISK_COLORS[riskClass] || '#64748b'
  const pct = Math.round((confidence ?? 0) * 100)
  const r = size / 2 - 12
  const c = 2 * Math.PI * r
  const filled = (pct / 100) * c
  const rotation = -90

  return (
    <div className="dial" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: `rotate(${rotation}deg)` }}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--panel-2)" strokeWidth="12" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${c}`}
          style={{ transition: 'stroke-dasharray 0.8s ease', filter: `drop-shadow(0 0 6px ${color}66)` }}
        />
      </svg>
      <div className="dial-center">
        <div className="dial-label" style={{ color }}>
          {riskClass || 'PENDING'}
        </div>
        <div style={{ fontFamily: 'var(--mono)', fontSize: size / 6, fontWeight: 700 }}>{pct}%</div>
        <div className="dial-label">{scoreLabel}</div>
      </div>
    </div>
  )
}
