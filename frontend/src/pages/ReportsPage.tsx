import { useEffect, useState } from 'react'
import { Download, Eye, FileText, Plus } from 'lucide-react'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import {
  downloadReportCsv,
  fetchReportDetail,
  fetchReportTypes,
  fetchReports,
  generateReport,
} from '../services/phase8Api'
import type { GeneratedReportRecord, ReportTypeOption } from '../types/phase8'

export function ReportsPage() {
  const { hasPermission } = useAuth()
  const canGenerate = hasPermission('reports:generate')
  const canExport = hasPermission('reports:export')

  const [types, setTypes] = useState<ReportTypeOption[]>([])
  const [reports, setReports] = useState<GeneratedReportRecord[]>([])
  const [selectedType, setSelectedType] = useState('daily_soc_summary')
  const [title, setTitle] = useState('')
  const [preview, setPreview] = useState<GeneratedReportRecord | null>(null)
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const reload = () => {
    fetchReports().then(setReports).catch(() => {})
  }

  useEffect(() => {
    fetchReportTypes().then(setTypes).catch(() => {})
    reload()
  }, [])

  const handleGenerate = async () => {
    setGenerating(true)
    setError(null)
    try {
      const created = await generateReport({
        report_type: selectedType,
        title: title.trim() || undefined,
      })
      setTitle('')
      setPreview(created)
      reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate report')
    } finally {
      setGenerating(false)
    }
  }

  const handlePreview = async (id: string) => {
    setError(null)
    try {
      const detail = await fetchReportDetail(id)
      setPreview(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load report preview')
    }
  }

  const handleExport = async (r: GeneratedReportRecord) => {
    setError(null)
    try {
      await downloadReportCsv(r.id, r.report_code)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV export failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="SOC Reporting Center"
        description="Generate, preview, and export tenant-scoped SOC reports directly from live database records with CSV formula-injection protection."
      />

      {error && <ErrorState description={error} />}

      {canGenerate && (
        <div className="soc-panel flex flex-wrap items-end gap-3 p-4">
          <div className="min-w-[220px]">
            <label className="mb-1 block text-xs font-medium text-slate-400">Report Type</label>
            <select
              value={selectedType}
              onChange={(e) => setSelectedType(e.target.value)}
              className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
            >
              {types.map((t) => (
                <option key={t.type} value={t.type}>{t.label}</option>
              ))}
            </select>
          </div>
          <div className="min-w-[240px] flex-1">
            <label className="mb-1 block text-xs font-medium text-slate-400">Custom Title (optional)</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Executive Weekly Briefing"
              className="w-full rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-xs text-slate-200"
            />
          </div>
          <button
            type="button"
            onClick={handleGenerate}
            disabled={generating}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            {generating ? 'Generating…' : 'Generate Report'}
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Report History ({reports.length})</h3>
          {reports.length === 0 ? (
            <EmptyState icon={FileText} title="No reports generated yet" description="Generate a report above to populate the archive." />
          ) : (
            <ul className="space-y-2 text-xs">
              {reports.map((r) => (
                <li key={r.id} className="rounded border border-border-subtle bg-obsidian-950/60 p-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="font-mono text-[11px] text-emerald-300">{r.report_code}</p>
                      <p className="mt-0.5 truncate font-medium text-slate-200">{r.title}</p>
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        {r.record_count} record(s) · {new Date(r.created_at).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handlePreview(r.id)}
                        className="inline-flex items-center gap-1 rounded border border-border-default px-2 py-1 text-[11px] text-slate-200 hover:border-emerald-500/40"
                      >
                        <Eye className="h-3 w-3" /> Preview
                      </button>
                      {canExport && (
                        <button
                          type="button"
                          onClick={() => handleExport(r)}
                          className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-300"
                        >
                          <Download className="h-3 w-3" /> CSV
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="soc-panel p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Report Preview</h3>
          {!preview ? (
            <EmptyState title="Select a report to preview" description="Click Preview on any generated report to inspect its database-backed contents." />
          ) : (
            <div className="space-y-3 text-xs">
              <div className="rounded border border-border-subtle bg-obsidian-950/60 p-3">
                <p className="font-semibold text-slate-200">{preview.title}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  {preview.report_code} · {preview.report_type} · {preview.record_count} records
                </p>
              </div>
              <pre className="max-h-[420px] overflow-auto rounded border border-border-subtle bg-obsidian-950/80 p-3 font-mono text-[11px] text-slate-300">
                {JSON.stringify(preview.payload, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
