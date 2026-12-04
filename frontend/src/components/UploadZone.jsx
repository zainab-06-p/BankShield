import { useRef, useState } from 'react'
import { api } from '../utils/api.js'

const MAX_APK_MB = 250 // keep in sync with APP_MAX_APK_SIZE_MB in the backend

const SAMPLE_URLS = [
  {
    label: 'Authentic · F-Droid client',
    url: 'https://f-droid.org/repo/org.fdroid.fdroid_1023052.apk',
  },
  {
    label: 'Fake · BadNews.A malware',
    url: 'https://cdn.jsdelivr.net/gh/ashishb/android-malware@master/BreakBottleneck/SamplesOfHIP2014TalkBreakBottleneck/BadNews.A/BadNews.A.apk',
  },
  {
    label: 'Clone · FakeBank.B (fake bank)',
    url: 'https://cdn.jsdelivr.net/gh/ashishb/android-malware@master/BreakBottleneck/SamplesOfHIP2014TalkBreakBottleneck/FakeBank.B/FakeBank.B.apk',
  },
]

export default function UploadZone({ onUploaded }) {
  const inputRef = useRef(null)
  const [mode, setMode] = useState('file') // 'file' | 'url'
  const [dragging, setDragging] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [url, setUrl] = useState('')

  async function handleFile(file) {
    if (!file) return
    if (!file.name.toLowerCase().endsWith('.apk')) {
      setError('Only .apk files are supported.')
      return
    }
    if (file.size > MAX_APK_MB * 1024 * 1024) {
      setError(`File exceeds the ${MAX_APK_MB} MB limit.`)
      return
    }
    setError(null)
    setBusy(true)
    try {
      const job = await api.uploadApk(file)
      if (onUploaded) onUploaded(job)
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  async function handleUrl(e) {
    e?.preventDefault()
    const target = url.trim()
    if (!target) return
    if (!/^https?:\/\//i.test(target)) {
      setError('URL must start with http:// or https://')
      return
    }
    setError(null)
    setBusy(true)
    try {
      const job = await api.ingestUrl(target)
      if (onUploaded) onUploaded(job)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="tabs" style={{ marginBottom: 14 }}>
        <button className={`tab${mode === 'file' ? ' active' : ''}`} onClick={() => setMode('file')}>
          Upload File
        </button>
        <button className={`tab${mode === 'url' ? ' active' : ''}`} onClick={() => setMode('url')}>
          Paste Link
        </button>
      </div>

      {mode === 'file' && (
        <div
          className={`upload-zone${dragging ? ' dragging' : ''}`}
          onClick={() => inputRef.current?.click()}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            handleFile(e.dataTransfer.files?.[0])
          }}
        >
          <input
            ref={inputRef}
            type="file"
            accept=".apk,application/vnd.android.package-archive"
            hidden
            onChange={(e) => handleFile(e.target.files?.[0])}
          />
          <div className="icon">{busy ? <span className="spin" style={{ width: 34, height: 34, borderWidth: 3 }} /> : '🛡️'}</div>
          <h3>{busy ? 'Submitting for analysis…' : 'Drag & drop an APK here'}</h3>
          <p>or <a onClick={(e) => { e.preventDefault(); inputRef.current?.click() }} style={{ cursor: 'pointer' }}>browse your files</a></p>
          <span className="btn btn-primary" onClick={(e) => { e.preventDefault(); inputRef.current?.click() }}>
            Select APK
          </span>
          <div className="file-hint">Android Package Archive (.apk) · max {MAX_APK_MB} MB</div>
        </div>
      )}

      {mode === 'url' && (
        <form onSubmit={handleUrl}>
          <div className="row">
            <input
              type="text"
              className="search-input"
              placeholder="https://example.com/app.apk"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={busy}
              autoFocus
            />
            <button className="btn btn-primary" type="submit" disabled={busy || !url.trim()}>
              {busy ? <span className="spin" /> : 'Fetch & Analyze'}
            </button>
          </div>
          <div className="text-sm faint mt" style={{ marginTop: 10 }}>
            The file is streamed server-side, size-capped at {MAX_APK_MB} MB, validated as a real APK, then
            queued through the same 9-stage pipeline as a file upload.
            Private/loopback hosts are blocked by default (SSRF guard).
          </div>
          {SAMPLE_URLS.length > 0 && (
            <div className="row mt" style={{ marginTop: 12, flexWrap: 'wrap', gap: 6 }}>
              <span className="text-sm faint">Try:</span>
              {SAMPLE_URLS.map((s) => (
                <button
                  key={s.label}
                  type="button"
                  className="btn btn-ghost"
                  style={{ fontSize: 11, padding: '5px 12px' }}
                  onClick={() => setUrl(s.url)}
                >
                  {s.label}
                </button>
              ))}
            </div>
          )}
        </form>
      )}

      {error && (
        <div className="notice notice-error mt" style={{ marginBottom: 0 }}>
          <span>⚠️</span>
          <span>{error}</span>
        </div>
      )}
    </div>
  )
}