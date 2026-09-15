import { Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/Layout.jsx'
import Dashboard from './pages/Dashboard.jsx'
import AnalysisResult from './pages/AnalysisResult.jsx'
import GraphExplorer from './pages/GraphExplorer.jsx'
import Search from './pages/Search.jsx'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="result/:jobId" element={<AnalysisResult />} />
        <Route path="graph" element={<GraphExplorer />} />
        <Route path="search" element={<Search />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}