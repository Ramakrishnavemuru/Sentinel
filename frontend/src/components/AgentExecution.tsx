import { useMemo } from 'react'
import { AlertCircle, Check, ChevronDown, Circle, LoaderCircle, Terminal } from 'lucide-react'
import type { QueryResult, SSEEvent } from '../lib/api'
import { Card } from './ui/card'

type StepStatus = 'pending' | 'active' | 'completed' | 'failed' | 'retrying'

const labels: Record<string, string> = {
  cve_lookup: 'Look up CVE IDs',
  semantic_retrieval: 'Search indexed CVEs',
  pdf_retrieval: 'Search uploaded PDFs',
  nvd_search: 'Search NVD',
  cvss_filter: 'Filter by CVSS score',
  software_match: 'Match affected software',
  vendor_advisory_lookup: 'Check vendor advisories',
  patch_verification: 'Verify patch evidence',
  kev_lookup: 'Check known exploitation',
}

function label(tool: string) {
  return labels[tool] || tool.replaceAll('_', ' ')
}

function eventText(event: SSEEvent) {
  const tool = String(event.tool || '')
  if (event.type === 'planning') return `${event.reason ? 'Updated plan' : 'Planned research'}: ${Array.isArray(event.plan) ? event.plan.map(x => label(String(x))).join(' → ') : ''}`
  if (event.type === 'tool_started') return `Started ${label(tool)}`
  if (event.type === 'tool_completed') return `${label(tool)} ${event.status === 'failed' ? 'failed' : 'completed'}${event.cve_count !== undefined ? ` · ${event.cve_count} CVEs in evidence` : ''}`
  if (event.type === 'retrieval_progress') return `${event.count} ${event.source === 'pdf_retrieval' ? 'PDF passages' : 'CVEs'} available after ${label(String(event.source || 'retrieval'))}`
  return String(event.message || 'Agent reported an error')
}

export function AgentExecution({ events, running, result, error, reporting }: {
  events: SSEEvent[]
  running: boolean
  result: QueryResult | null
  error: string
  reporting: boolean
}) {
  const progress = useMemo(() => {
    const steps: string[] = []
    const status: Record<string, StepStatus> = {}
    const evidence: Record<string, string> = {}
    for (const event of events) {
      if (event.type === 'planning' && Array.isArray(event.plan)) {
        for (const raw of event.plan) {
          const tool = String(raw)
          if (!steps.includes(tool)) {
            steps.push(tool)
            status[tool] = 'pending'
          }
        }
        if (typeof event.reason === 'string' && event.reason.startsWith('retry ')) {
          const tool = event.reason.slice(6)
          if (status[tool] === 'failed') status[tool] = 'retrying'
        }
      }
      if (event.type === 'tool_started') {
        const tool = String(event.tool || '')
        if (!steps.includes(tool)) steps.push(tool)
        status[tool] = 'active'
      }
      if (event.type === 'tool_completed') {
        const tool = String(event.tool || '')
        if (!steps.includes(tool)) steps.push(tool)
        status[tool] = event.status === 'failed' ? 'failed' : 'completed'
        if (event.error) evidence[tool] = String(event.error)
      }
      if (event.type === 'retrieval_progress') {
        const tool = String(event.source || '')
        evidence[tool] = `${event.count} ${tool === 'pdf_retrieval' ? 'PDF passages' : 'CVEs'} in evidence`
      }
    }
    const completed = steps.filter(tool => status[tool] === 'completed').length + (result ? 1 : 0)
    const total = steps.length ? steps.length + 1 : 0
    const activeTool = steps.find(tool => status[tool] === 'active' || status[tool] === 'retrying')
    const allToolsSettled = steps.length > 0 && steps.every(tool => status[tool] === 'completed' || status[tool] === 'failed')
    const writing = Boolean(result || reporting || (running && allToolsSettled))
    return { steps, status, evidence, completed, total, activeTool, writing, percent: total ? Math.round(completed / total * 100) : 0 }
  }, [events, result, reporting, running])

  const current = result ? result.partial ? 'Report finished with gaps' : 'Investigation complete'
    : !running && error ? 'Investigation stopped'
      : progress.activeTool ? `${progress.status[progress.activeTool] === 'retrying' ? 'Retrying' : 'Working on'} ${label(progress.activeTool)}`
        : progress.writing ? 'Writing the evidence report'
          : running ? progress.steps.length ? 'Preparing the next research step' : 'Planning the investigation'
            : 'Awaiting a question'

  return <Card className="min-w-0 p-5">
    <div className="flex items-center gap-2"><Terminal size={17} className="text-cyan-400"/><h2 className="font-semibold text-white">Agent execution</h2>{running && <span className="ml-auto size-2 animate-pulse rounded-full bg-cyan-400"/>}</div>
    <p className="mt-4 text-sm font-medium text-slate-200" role="status" aria-live="polite">{current}</p>
    <div className="mt-4 flex items-center justify-between gap-3 text-xs text-slate-400"><span>{progress.total ? `${progress.completed} of ${progress.total} steps complete` : 'No steps planned yet'}</span><span>{progress.percent}%</span></div>
    <div role="progressbar" aria-label="Investigation progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={progress.percent} className="mt-2 h-2 overflow-hidden rounded-full bg-slate-800"><div className="h-full rounded-full bg-cyan-400 transition-[width] duration-500" style={{width:`${progress.percent}%`}}/></div>
    {progress.steps.length > 0 && <ol className="mt-5 space-y-1" aria-label="Investigation steps">
      {progress.steps.map((tool, index) => <li key={tool} className="flex min-w-0 items-start gap-3 rounded-lg px-2 py-2 text-sm">
        <span className={`mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border ${progress.status[tool] === 'completed' ? 'border-teal-500 bg-teal-500/15 text-teal-300' : progress.status[tool] === 'active' || progress.status[tool] === 'retrying' ? 'border-cyan-400 bg-cyan-400/10 text-cyan-300' : progress.status[tool] === 'failed' ? 'border-red-400 bg-red-400/10 text-red-300' : 'border-slate-600 text-slate-500'}`}>
          {progress.status[tool] === 'completed' ? <Check size={12}/> : progress.status[tool] === 'active' || progress.status[tool] === 'retrying' ? <LoaderCircle size={12} className="animate-spin"/> : progress.status[tool] === 'failed' ? <AlertCircle size={12}/> : <Circle size={9}/>}
        </span>
        <div className="min-w-0 flex-1"><p className={progress.status[tool] === 'active' || progress.status[tool] === 'retrying' ? 'font-medium text-cyan-200' : progress.status[tool] === 'completed' ? 'text-slate-200' : 'text-slate-400'}>{index + 1}. {label(tool)}</p>{progress.evidence[tool] && <p className="mt-0.5 break-words text-xs text-slate-500">{progress.evidence[tool]}</p>}</div>
        <span className="shrink-0 text-[11px] text-slate-500">{progress.status[tool] === 'retrying' ? 'Retrying' : progress.status[tool] === 'active' ? 'Running' : progress.status[tool] === 'completed' ? 'Done' : progress.status[tool] === 'failed' ? 'Failed' : 'Queued'}</span>
      </li>)}
      <li className="flex items-center gap-3 rounded-lg px-2 py-2 text-sm"><span className={`flex size-5 shrink-0 items-center justify-center rounded-full border ${result ? 'border-teal-500 bg-teal-500/15 text-teal-300' : progress.writing ? 'border-cyan-400 bg-cyan-400/10 text-cyan-300' : 'border-slate-600 text-slate-500'}`}>{result ? <Check size={12}/> : progress.writing ? <LoaderCircle size={12} className="animate-spin"/> : <Circle size={9}/>}</span><span className={progress.writing ? 'text-slate-200' : 'text-slate-400'}>{progress.steps.length + 1}. Write evidence report</span><span className="ml-auto text-[11px] text-slate-500">{result ? 'Done' : progress.writing ? 'Running' : 'Queued'}</span></li>
    </ol>}
    <details className="mt-5 border-t border-slate-800 pt-4 text-xs"><summary className="flex cursor-pointer list-none items-center justify-between text-slate-400 hover:text-white">Detailed activity · {events.length} updates <ChevronDown size={15}/></summary><ol className="mt-4 max-h-72 space-y-3 overflow-y-auto border-l border-slate-700 pl-4">{events.length ? events.map((event, index) => <li key={`${event.timestamp}-${index}`} className="relative text-slate-400 before:absolute before:-left-[21px] before:top-1 before:size-2 before:rounded-full before:border before:border-cyan-400 before:bg-[#101925]"><span className="font-medium text-cyan-300">{event.type.replaceAll('_', ' ')}</span><p className="mt-1 break-words">{eventText(event)}</p></li>) : <li>Tool activity will appear during a run.</li>}</ol></details>
  </Card>
}
