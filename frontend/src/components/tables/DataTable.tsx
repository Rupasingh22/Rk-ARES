import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { cn } from '../../lib/cn'
import { EmptyState } from '../ui/EmptyState'

export interface ColumnDef<T> {
  key: string
  header: string
  sortable?: boolean
  sortValue?: (row: T) => string | number
  render: (row: T) => ReactNode
  className?: string
}

interface DataTableProps<T> {
  data: T[]
  columns: ColumnDef<T>[]
  getRowKey: (row: T) => string
  pageSize?: number
  onRowClick?: (row: T) => void
  emptyTitle?: string
  emptyDescription?: string
  emptyAction?: ReactNode
  caption?: string
}

export function DataTable<T>({
  data,
  columns,
  getRowKey,
  pageSize = 6,
  onRowClick,
  emptyTitle = 'No matching records',
  emptyDescription = 'Try adjusting your search or filter criteria.',
  emptyAction,
  caption,
}: DataTableProps<T>) {
  const [sortKey, setSortKey] = useState<string | null>(null)
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')
  const [page, setPage] = useState(1)

  const sortedData = useMemo(() => {
    if (!sortKey) return data
    const column = columns.find((col) => col.key === sortKey)
    if (!column?.sortValue) return data
    const getter = column.sortValue
    return [...data].sort((a, b) => {
      const av = getter(a)
      const bv = getter(b)
      if (av === bv) return 0
      const cmp = typeof av === 'number' && typeof bv === 'number'
        ? av - bv
        : String(av).localeCompare(String(bv))
      return sortDir === 'asc' ? cmp : -cmp
    })
  }, [columns, data, sortDir, sortKey])

  const totalPages = Math.max(1, Math.ceil(sortedData.length / pageSize))
  const safePage = Math.min(page, totalPages)
  const paginatedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize
    return sortedData.slice(start, start + pageSize)
  }, [pageSize, safePage, sortedData])

  const handleSort = (key: string) => {
    setPage(1)
    if (sortKey !== key) {
      setSortKey(key)
      setSortDir('asc')
      return
    }
    setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'))
  }

  if (data.length === 0) {
    return (
      <EmptyState
        title={emptyTitle}
        description={emptyDescription}
        action={emptyAction}
      />
    )
  }

  const startIndex = (safePage - 1) * pageSize + 1
  const endIndex = Math.min(safePage * pageSize, sortedData.length)

  return (
    <div className="w-full min-w-0 space-y-3">
      <div className="w-full overflow-x-auto rounded-lg border border-graphite-border">
        <table className="w-full min-w-[780px] border-collapse text-left text-sm">
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead className="bg-obsidian-900/90 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              {columns.map((col) => {
                const isSorted = sortKey === col.key
                const SortIcon = !isSorted
                  ? ArrowUpDown
                  : sortDir === 'asc'
                    ? ArrowUp
                    : ArrowDown
                return (
                  <th
                    key={col.key}
                    scope="col"
                    className={cn(
                      'border-b border-border-subtle px-4 py-3 font-medium whitespace-nowrap',
                      col.className,
                    )}
                  >
                    {col.sortable && col.sortValue ? (
                      <button
                        type="button"
                        onClick={() => handleSort(col.key)}
                        className="inline-flex items-center gap-1.5 hover:text-slate-100 transition"
                      >
                        <span>{col.header}</span>
                        <SortIcon className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle bg-obsidian-850/60">
            {paginatedRows.map((row) => (
              <tr
                key={getRowKey(row)}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                tabIndex={onRowClick ? 0 : undefined}
                onKeyDown={
                  onRowClick
                    ? (event) => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          onRowClick(row)
                        }
                      }
                    : undefined
                }
                className={cn(
                  'transition-colors',
                  onRowClick &&
                    'cursor-pointer hover:bg-obsidian-750/80 focus-visible:bg-obsidian-750/80',
                )}
              >
                {columns.map((col) => (
                  <td
                    key={col.key}
                    className={cn('px-4 py-3 text-xs text-slate-300 align-middle', col.className)}
                  >
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
        <span>
          Showing <strong className="text-slate-200">{startIndex}–{endIndex}</strong> of{' '}
          <strong className="text-slate-200">{sortedData.length}</strong> records
        </span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={safePage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous page"
            className="inline-flex items-center gap-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-slate-300 transition hover:bg-obsidian-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Prev</span>
          </button>
          <span className="px-1 tabular-nums">
            Page {safePage} / {totalPages}
          </span>
          <button
            type="button"
            disabled={safePage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            aria-label="Next page"
            className="inline-flex items-center gap-1 rounded-md border border-border-default bg-obsidian-900 px-2.5 py-1.5 text-slate-300 transition hover:bg-obsidian-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <span>Next</span>
            <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  )
}
