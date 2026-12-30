import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts'
import { SEVERITY_META, SEVERITY_ORDER } from '../../data/fixtures'
import type { Severity } from '../../types/security'

interface SeverityDistributionChartProps {
  counts: Record<Severity, number>
}

export function SeverityDistributionChart({ counts }: SeverityDistributionChartProps) {
  const data = SEVERITY_ORDER.map((sev) => ({
    key: sev,
    name: SEVERITY_META[sev].label,
    value: counts[sev],
    color: SEVERITY_META[sev].color,
  }))

  const total = data.reduce((sum, item) => sum + item.value, 0)

  return (
    <div className="flex flex-col gap-4 sm:flex-row sm:items-center lg:flex-col xl:flex-row">
      <div className="relative h-[200px] w-full sm:w-[200px] shrink-0 mx-auto">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={58}
              outerRadius={84}
              paddingAngle={2}
              stroke="rgba(6,10,20,0.8)"
              strokeWidth={2}
            >
              {data.map((entry) => (
                <Cell key={entry.key} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{
                backgroundColor: '#151D1A',
                borderColor: '#2B3933',
                borderRadius: '0.5rem',
                fontSize: '12px',
                color: '#F3F7F5',
              }}
            />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold text-slate-100 tabular-nums">{total}</span>
          <span className="text-[11px] uppercase tracking-wider text-slate-400">Alerts</span>
        </div>
      </div>

      <ul className="flex-1 space-y-2 text-xs" aria-label="Severity breakdown">
        {data.map((item) => {
          const pct = total > 0 ? Math.round((item.value / total) * 100) : 0
          return (
            <li
              key={item.key}
              className="flex items-center justify-between gap-3 rounded-lg border border-border-subtle bg-obsidian-900/50 px-3 py-1.5"
            >
              <span className="flex items-center gap-2 text-slate-200">
                <span
                  className="h-2.5 w-2.5 rounded-full shrink-0"
                  style={{ backgroundColor: item.color }}
                  aria-hidden="true"
                />
                <span>{item.name}</span>
              </span>
              <span className="font-mono text-slate-300 tabular-nums">
                {item.value} <span className="text-slate-500">({pct}%)</span>
              </span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
