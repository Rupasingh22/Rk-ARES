import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { SEVERITY_META, SEVERITY_ORDER } from '../../data/fixtures'
import type { AlertTrendPoint } from '../../types/security'

interface AlertTrendsChartProps {
  data: AlertTrendPoint[]
}

export function AlertTrendsChart({ data }: AlertTrendsChartProps) {
  return (
    <div className="h-[270px] w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
          <defs>
            {SEVERITY_ORDER.map((sev) => (
              <linearGradient key={sev} id={`grad-${sev}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={SEVERITY_META[sev].color} stopOpacity={0.35} />
                <stop offset="95%" stopColor={SEVERITY_META[sev].color} stopOpacity={0.02} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(43,57,51,0.8)" vertical={false} />
          <XAxis
            dataKey="bucket"
            tick={{ fill: '#A6B5AE', fontSize: 11 }}
            axisLine={{ stroke: '#2B3933' }}
            tickLine={false}
          />
          <YAxis
            allowDecimals={false}
            tick={{ fill: '#A6B5AE', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#151D1A',
              borderColor: '#2B3933',
              borderRadius: '0.5rem',
              fontSize: '12px',
              color: '#F3F7F5',
            }}
          />
          <Legend
            iconType="circle"
            wrapperStyle={{ fontSize: '11px', color: '#94a3b8', paddingTop: '8px' }}
          />
          {SEVERITY_ORDER.map((sev) => (
            <Area
              key={sev}
              type="monotone"
              dataKey={sev}
              name={SEVERITY_META[sev].label}
              stackId="alerts"
              stroke={SEVERITY_META[sev].color}
              strokeWidth={1.75}
              fill={`url(#grad-${sev})`}
            />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
