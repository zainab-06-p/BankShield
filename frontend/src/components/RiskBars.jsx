import { RISK_COLORS, RISK_ORDER } from '../utils/api.js'

export default function RiskBars({ probabilities }) {
  if (!probabilities) return null
  const total = Object.values(probabilities).reduce((a, b) => a + (b || 0), 0) || 1
  return (
    <div>
      {RISK_ORDER.map((cls) => {
        const val = probabilities[cls] || 0
        const pct = Math.round((val / total) * 10000) / 100
        return (
          <div className="prob-row" key={cls}>
            <div className="prob-head">
              <span className="cls" style={{ color: RISK_COLORS[cls] }}>
                {cls}
              </span>
              <span className="pct">{pct.toFixed(2)}%</span>
            </div>
            <div className="prob-bar">
              <div
                className="prob-fill"
                style={{ width: `${(val / total) * 100}%`, background: RISK_COLORS[cls] }}
              />
            </div>
          </div>
        )
      })}
    </div>
  )
}