import { CheckCircle2, Info } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { DemoDataBanner } from '../components/ui/DemoDataBanner'
import { SeverityBadge } from '../components/ui/SeverityBadge'
import { MODULE_PREVIEWS } from '../features/preview/modulePreviews'

interface ModulePreviewPageProps {
  path: string
}

export function ModulePreviewPage({ path }: ModulePreviewPageProps) {
  const config = MODULE_PREVIEWS[path]

  if (!config) {
    return null
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={config.title}
        description={config.subtitle}
        badges={
          <>
            <span className="inline-flex items-center rounded-full border border-sky-500/35 bg-sky-500/15 px-2.5 py-1 text-xs font-medium text-sky-200">
              Phase 2 Preview
            </span>
            <DemoDataBanner />
          </>
        }
        actions={
          <Link
            to="/overview"
            className="inline-flex h-9 items-center rounded-lg border border-border-default bg-obsidian-900 px-3.5 text-xs font-medium text-slate-200 transition hover:border-border-strong hover:bg-obsidian-800"
          >
            Back to Security Overview
          </Link>
        }
      />

      <div className="flex items-start gap-3 rounded-xl border border-sky-500/25 bg-sky-500/5 p-4 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent-cyan" aria-hidden="true" />
        <p>{config.phaseNote}</p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <section className="soc-panel p-5 lg:col-span-5">
          <h2 className="text-sm font-semibold text-slate-100">Planned Capabilities</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Scope reserved for future approved phases
          </p>
          <ul className="mt-4 space-y-2.5">
            {config.plannedCapabilities.map((item) => (
              <li
                key={item}
                className="flex items-start gap-2.5 rounded-lg border border-border-subtle bg-obsidian-900/50 px-3 py-2.5 text-xs text-slate-200"
              >
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-cyan" aria-hidden="true" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </section>

        <section className="soc-panel p-5 lg:col-span-7">
          <h2 className="text-sm font-semibold text-slate-100">Representative Sample UI</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Read-only synthetic placeholders illustrating layout structure
          </p>
          <div className="mt-4 space-y-3">
            {config.sampleItems.map((item) => (
              <article
                key={item.id}
                className="rounded-xl border border-border-subtle bg-obsidian-900/60 p-4 transition hover:border-border-default"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-accent-cyan">{item.id}</span>
                  {item.severity ? (
                    <SeverityBadge severity={item.severity} />
                  ) : item.badge ? (
                    <span className="rounded-full border border-border-default bg-obsidian-800 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                      {item.badge}
                    </span>
                  ) : null}
                </div>
                <h3 className="mt-2 text-sm font-medium text-slate-100">{item.title}</h3>
                <p className="mt-0.5 text-xs text-slate-400">{item.meta}</p>
                <p className="mt-2 text-xs text-slate-500">{item.detail}</p>
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  )
}
