export default function StageProgress({ stages, currentStage }) {
  return (
    <div className="stage-list">
      {stages.map((s, i) => {
        let cls = ''
        let detail = null
        if (currentStage) {
          const cur = currentStage[s.key]
          if (cur) {
            if (cur.status === 'COMPLETED') cls = 'done'
            else if (cur.status === 'RUNNING') cls = 'active'
            else if (cur.status === 'FAILED' || cur.status === 'ERROR') cls = 'error'
            detail = cur.status
            if (cur.detail) detail += ` · ${cur.detail}`
          }
        }
        return (
          <div key={s.key} className={`stage-row ${cls}`}>
            <div className="stage-icon">
              {cls === 'done' ? '✓' : cls === 'error' ? '!' : i + 1}
            </div>
            <div className="stage-info">
              <div className="stage-name">{s.name}</div>
              {detail && <div className="stage-detail">{detail}</div>}
            </div>
            {cls === 'active' && (
              <div className="stage-detail">
                <span className="spin" />
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}