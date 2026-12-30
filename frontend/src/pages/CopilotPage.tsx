import { useEffect, useState } from 'react'
import { Archive, Bot, ExternalLink, MessageSquarePlus, Send, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router-dom'
import { PageHeader } from '../components/layout/PageHeader'
import { EmptyState } from '../components/ui/EmptyState'
import { ErrorState } from '../components/ui/ErrorState'
import { useAuth } from '../features/auth/useAuth'
import {
  archiveConversation,
  createConversation,
  fetchConversationDetail,
  fetchConversations,
  fetchCopilotStatus,
  sendCopilotMessage,
} from '../services/phase9Api'
import type { AIConversationRecord, AIMessageRecord, AIProviderStatus } from '../types/phase9'

export function CopilotPage() {
  const { hasPermission } = useAuth()
  const canExecute = hasPermission('copilot:execute')

  const [status, setStatus] = useState<AIProviderStatus | null>(null)
  const [conversations, setConversations] = useState<AIConversationRecord[]>([])
  const [activeId, setActiveId] = useState<string | null>(null)
  const [messages, setMessages] = useState<AIMessageRecord[]>([])
  const [input, setInput] = useState('')
  const [contextType, setContextType] = useState('')
  const [contextRef, setContextRef] = useState('')
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refreshList = () => {
    fetchConversations(false).then(setConversations).catch(() => {})
  }

  useEffect(() => {
    const ctrl = new AbortController()
    fetchCopilotStatus(ctrl.signal).then(setStatus).catch(() => {})
    fetchConversations(false, ctrl.signal).then(setConversations).catch(() => {})
    return () => ctrl.abort()
  }, [])

  useEffect(() => {
    if (!activeId) return
    const ctrl = new AbortController()
    fetchConversationDetail(activeId, ctrl.signal)
      .then((res) => {
        setMessages(res.messages)
        setError(null)
      })
      .catch((err) => {
        if (ctrl.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Failed to load conversation')
      })
    return () => ctrl.abort()
  }, [activeId])

  const handleNewChat = async () => {
    setError(null)
    try {
      const created = await createConversation({
        title: contextRef ? `Investigation: ${contextType} ${contextRef}` : 'SOC Investigation Chat',
        context_type: contextType || null,
        context_ref: contextRef.trim() || null,
      })
      setActiveId(created.id)
      setMessages([])
      refreshList()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create conversation')
    }
  }

  const handleSend = async () => {
    if (!activeId || !input.trim()) return
    setSending(true)
    setError(null)
    try {
      const res = await sendCopilotMessage(activeId, input.trim())
      setMessages((prev) => [...prev, res.user_message, res.assistant_message])
      setInput('')
      refreshList()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send message')
    } finally {
      setSending(false)
    }
  }

  const handleArchive = async (id: string) => {
    try {
      await archiveConversation(id, true)
      if (activeId === id) {
        setActiveId(null)
        setMessages([])
      }
      refreshList()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Archive failed')
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Security Copilot"
        description="Advisory conversational assistant grounded in authorized RK-ARES records with evidence citations and prompt-injection defense."
        badges={
          status && (
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                status.configured
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              {status.configured ? `Provider: ${status.provider}` : 'AI Provider Unconfigured'}
            </span>
          )
        }
      />

      {status && !status.configured && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          {status.message} Verified telemetry citations will still be collected without fabricated AI responses.
        </div>
      )}
      {error && <ErrorState description={error} />}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-4">
        <div className="soc-panel space-y-4 p-4">
          {canExecute && (
            <div className="space-y-2 border-b border-border-subtle pb-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">New Context Chat</p>
              <select
                value={contextType}
                onChange={(e) => setContextType(e.target.value)}
                className="w-full rounded-md border border-border-default bg-obsidian-900 px-2 py-1.5 text-xs text-slate-200"
              >
                <option value="">General SOC (24h metrics)</option>
                <option value="alert">Security Alert</option>
                <option value="incident">Security Incident</option>
              </select>
              {contextType && (
                <input
                  type="text"
                  value={contextRef}
                  onChange={(e) => setContextRef(e.target.value)}
                  placeholder="Alert / Incident code"
                  className="w-full rounded-md border border-border-default bg-obsidian-900 px-2 py-1.5 text-xs text-slate-200"
                />
              )}
              <button
                type="button"
                onClick={handleNewChat}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <MessageSquarePlus className="h-3.5 w-3.5" /> New Conversation
              </button>
            </div>
          )}

          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Conversations ({conversations.length})
            </p>
            {conversations.length === 0 ? (
              <p className="text-xs text-slate-500">No conversations yet.</p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {conversations.map((c) => (
                  <li
                    key={c.id}
                    className={`flex items-center justify-between gap-1 rounded border p-2 ${
                      activeId === c.id
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                        : 'border-border-subtle bg-obsidian-950/50 text-slate-300'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => setActiveId(c.id)}
                      className="min-w-0 flex-1 truncate text-left"
                    >
                      {c.title}
                    </button>
                    {canExecute && (
                      <button
                        type="button"
                        onClick={() => handleArchive(c.id)}
                        className="text-slate-500 hover:text-amber-300"
                        aria-label="Archive conversation"
                      >
                        <Archive className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        <div className="soc-panel flex min-h-[500px] flex-col p-4 xl:col-span-3">
          {!activeId ? (
            <EmptyState
              icon={Bot}
              title="Select or start a conversation"
              description="Ask context-aware questions about critical alerts, incidents, risk scores, or detection analytics."
            />
          ) : (
            <>
              <div className="flex-1 space-y-3 overflow-y-auto pb-4">
                {messages.length === 0 && (
                  <p className="text-xs text-slate-500">
                    Try asking: &quot;Summarize critical alerts from the last 24 hours&quot; or &quot;Explain why this incident has a high risk score.&quot;
                  </p>
                )}
                {messages.map((m) => (
                  <div
                    key={m.id}
                    className={`rounded-lg border p-3 text-xs ${
                      m.role === 'user'
                        ? 'ml-auto max-w-[80%] border-emerald-500/30 bg-emerald-500/10 text-slate-100'
                        : 'max-w-[90%] border-border-subtle bg-obsidian-950/70 text-slate-200'
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 text-[10px] uppercase text-slate-400">
                      <span>{m.role}</span>
                      <div className="flex items-center gap-2">
                        {m.injection_flagged && (
                          <span className="inline-flex items-center gap-1 text-amber-300">
                            <ShieldAlert className="h-3 w-3" /> Injection flagged
                          </span>
                        )}
                        {m.confidence !== null && <span>Confidence: {m.confidence}%</span>}
                      </div>
                    </div>
                    <p className="whitespace-pre-wrap leading-relaxed">{m.content}</p>
                    {m.citations.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5 border-t border-border-subtle pt-2">
                        {m.citations.map((cit, idx) => (
                          <Link
                            key={idx}
                            to={cit.link}
                            className="inline-flex items-center gap-1 rounded bg-obsidian-800 px-2 py-0.5 text-[10px] text-emerald-300 hover:underline"
                          >
                            {cit.label || String(cit.ref)} <ExternalLink className="h-2.5 w-2.5" />
                          </Link>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {canExecute && (
                <div className="flex items-center gap-2 border-t border-border-subtle pt-3">
                  <input
                    type="text"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !e.shiftKey) {
                        e.preventDefault()
                        handleSend()
                      }
                    }}
                    placeholder="Ask a security question..."
                    className="flex-1 rounded-md border border-border-default bg-obsidian-900 px-3 py-2 text-xs text-slate-200"
                  />
                  <button
                    type="button"
                    onClick={handleSend}
                    disabled={sending || !input.trim()}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Send className="h-3.5 w-3.5" /> {sending ? 'Sending…' : 'Send'}
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
