import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import App from '../App'
import { streamQuery } from '../lib/api'
import { PatchPanel } from '../components/common'
import { MarkdownReport } from '../components/MarkdownReport'
import { AgentExecution } from '../components/AgentExecution'
import type { QueryResult, SSEEvent } from '../lib/api'
function wrap(path:string){const client=new QueryClient({defaultOptions:{queries:{retry:false}}});return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[path]}><App/></MemoryRouter></QueryClientProvider>)}
const settings={llm_provider:'anthropic',default_top_k:5,default_severity:null,ingest_limit:50,ingest_days_back:30,api_connected:true,llm_configured:false}
beforeEach(()=>{vi.stubGlobal('fetch',vi.fn(async(input:string)=>{const url=String(input);if(url.includes('/settings'))return new Response(JSON.stringify(settings),{status:200});if(url.includes('/cves'))return new Response(JSON.stringify({items:[],total:0,page:1,page_size:20}),{status:200});if(url.includes('/agent/runs'))return new Response(JSON.stringify([]),{status:200});if(url.includes('/health'))return new Response(JSON.stringify({status:'ok',weaviate:'connected',cves_indexed:0}),{status:200});return new Response(JSON.stringify({detail:'Not found'}),{status:404})}));sessionStorage.clear()})
afterEach(()=>{cleanup();vi.unstubAllGlobals()})
describe('dashboard navigation and state',()=>{
 it('renders navigation and settings without secrets',async()=>{wrap('/settings');expect(screen.getByRole('navigation',{name:'Main navigation'})).toBeInTheDocument();expect(await screen.findByText('Research preferences')).toBeInTheDocument();expect(screen.getByText(/API keys are read from backend/)).toBeInTheDocument();expect(screen.getByRole('button',{name:'Open menu'})).toBeInTheDocument()})
 it('runs explorer filters on the backend',async()=>{wrap('/cves');const search=await screen.findByPlaceholderText('Search CVE ID or description');fireEvent.change(search,{target:{value:'CVE-2024-12345'}});fireEvent.click(screen.getByRole('button',{name:'Search'}));await waitFor(()=>expect(vi.mocked(fetch).mock.calls.some(call=>String(call[0]).includes('search=CVE-2024-12345'))).toBe(true));expect(await screen.findByText('No matching CVEs')).toBeInTheDocument()})
 it('shows a meaningful agent activity empty state',async()=>{wrap('/runs');expect(await screen.findByText('No agent runs yet')).toBeInTheDocument()})
})
it('parses incremental SSE events across network chunks',async()=>{const text='event: llm_token\ndata: {"type":"llm_token","timestamp":"t","text":"hel"}\n\nevent: llm_token\ndata: {"type":"llm_token","timestamp":"t","text":"lo"}\n\n';const bytes=new TextEncoder().encode(text);const stream=new ReadableStream<Uint8Array>({start(controller){controller.enqueue(bytes.slice(0,37));controller.enqueue(bytes.slice(37));controller.close()}});vi.stubGlobal('fetch',vi.fn(async()=>new Response(stream,{status:200})));const tokens:string[]=[];await streamQuery({query:'test',top_k:1},event=>tokens.push(String(event.text)),new AbortController().signal);expect(tokens).toEqual(['hel','lo'])})
it('renders verified patch evidence without inventing a workaround',()=>{render(<PatchPanel patch={{cve_id:'CVE-2024-12345',vendor:'Apache',product:'Geode',affected_versions:['2.0.0'],fixed_versions:['2.0.3'],patch_available:true,verification_status:'verified_fixed_version',official_advisory_url:'https://apache.org/advisory',workarounds:[],recommended_action:'Upgrade to the documented fixed branch.',sources:['https://apache.org/advisory'],checked_at:'2026-11-07T00:00:00Z',kev:false,priority:'high'}}/>);expect(screen.getByText('2.0.3')).toBeInTheDocument();expect(screen.getByText('verified fixed version')).toBeInTheDocument();expect(screen.queryByText('Official workarounds')).not.toBeInTheDocument()})
it('shows streamed analyst progress and a final report',async()=>{const response={query:'Investigate CVE-2024-12345',results:[],summary:'Live report',agent_steps:['planner'],run_id:'r1',partial:false,plan:['cve_lookup']};const sse=['agent_started','planning','tool_started','llm_token','agent_completed'].map(type=>`event: ${type}\ndata: ${JSON.stringify({type,timestamp:'t',...(type==='planning'?{plan:['cve_lookup']}:type==='tool_started'?{tool:'cve_lookup'}:type==='llm_token'?{text:'Live report'}:type==='agent_completed'?{result:response}:{run_id:'r1'})})}\n\n`).join('');vi.stubGlobal('fetch',vi.fn(async(input:string)=>String(input).includes('/query/stream')?new Response(sse,{status:200}):new Response(JSON.stringify(settings),{status:200})));wrap('/analyst');fireEvent.change(await screen.findByRole('textbox',{name:'What would you like to investigate?'}),{target:{value:response.query}});fireEvent.click(screen.getByRole('button',{name:'Investigate'}));expect(await screen.findByText('Live report')).toBeInTheDocument();fireEvent.click(screen.getAllByText(/Detailed activity/)[0]);expect(screen.getAllByText('Started Look up CVE IDs').length).toBeGreaterThan(0)})

it('formats analyst headings, evidence tables, and links',()=>{
  render(<MarkdownReport text={'**Critical OpenSSL vulnerabilities**\n\n| CVE | Severity | CVSS |\n| --- | --- | --- |\n| CVE-2024-12345 | CRITICAL | 9.8 |\n\n## Notes & Conflicts\n\n- Check the vendor advisory.\n\n[Advisory](https://example.com/advisory)'} />)
  expect(screen.getByText('Critical OpenSSL vulnerabilities').tagName).toBe('STRONG')
  expect(screen.getByRole('table')).toBeInTheDocument()
  expect(screen.getByRole('table').parentElement).toHaveClass('overflow-x-auto')
  expect(screen.getByRole('heading',{name:'Notes & Conflicts'})).toBeInTheDocument()
  expect(screen.getByRole('link',{name:'Advisory'})).toHaveAttribute('href','https://example.com/advisory')
})

it('tracks the active tool and completed research steps from streamed events',()=>{
  const planning:SSEEvent={type:'planning',timestamp:'t1',plan:['cve_lookup','nvd_search']}
  const started:SSEEvent={type:'tool_started',timestamp:'t2',tool:'cve_lookup'}
  const done:SSEEvent={type:'tool_completed',timestamp:'t3',tool:'cve_lookup',cve_count:1}
  const next:SSEEvent={type:'tool_started',timestamp:'t4',tool:'nvd_search'}
  const secondDone:SSEEvent={type:'tool_completed',timestamp:'t5',tool:'nvd_search',cve_count:3}
  const props={running:true,error:'',reporting:false,result:null}
  const view=render(<AgentExecution {...props} events={[planning,started]}/> )
  expect(screen.getByRole('status')).toHaveTextContent('Working on Look up CVE IDs')
  expect(screen.getByRole('progressbar',{name:'Investigation progress'})).toHaveAttribute('aria-valuenow','0')
  view.rerender(<AgentExecution {...props} events={[planning,started,done,next]}/> )
  expect(screen.getByRole('status')).toHaveTextContent('Working on Search NVD')
  expect(screen.getByText('1 of 3 steps complete')).toBeInTheDocument()
  const result:QueryResult={query:'test',results:[],summary:'Done',agent_steps:[],run_id:'r1',partial:false,plan:['cve_lookup','nvd_search'],citations:[],conflicts:[]}
  view.rerender(<AgentExecution {...props} running={false} result={result} events={[planning,started,done,next,secondDone]}/> )
  expect(screen.getByRole('status')).toHaveTextContent('Investigation complete')
  expect(screen.getByRole('progressbar',{name:'Investigation progress'})).toHaveAttribute('aria-valuenow','100')
})

it('uploads a PDF with metadata using multipart form data',async()=>{
  const document={document_id:'a'.repeat(64),filename:'advisory.pdf',source_url:null,vendor:'Example',publication_date:null,cve_ids:['CVE-2026-12345'],pages:2,chunks:3,ocr_pages:1,created_at:'2026-11-08T00:00:00Z'}
  const calls:{input:string;init?:RequestInit}[]=[]
  vi.stubGlobal('fetch',vi.fn(async(input:string,init?:RequestInit)=>{calls.push({input:String(input),init});if(String(input).endsWith('/documents/upload'))return new Response(JSON.stringify({document,already_indexed:false}),{status:200});return new Response(JSON.stringify([]),{status:200})}))
  wrap('/documents')
  expect(await screen.findByText('No PDFs indexed')).toBeInTheDocument()
  fireEvent.change(screen.getByLabelText('PDF files'),{target:{files:[new File(['%PDF-1.4'],'advisory.pdf',{type:'application/pdf'})]}})
  fireEvent.change(screen.getByPlaceholderText('e.g. Apache'),{target:{value:'Example'}})
  fireEvent.click(screen.getByRole('button',{name:'Upload 1 PDF'}))
  expect(await screen.findByText(/Indexed 3 passages from advisory.pdf/)).toBeInTheDocument()
  const upload=calls.find(call=>call.input.endsWith('/documents/upload'))!
  expect(upload.init?.body).toBeInstanceOf(FormData)
  expect((upload.init?.body as FormData).get('vendor')).toBe('Example')
  expect(upload.init?.headers).toBeUndefined()
})

it('shows cited PDF pages and source discrepancies in the analyst',async()=>{
  const response={query:'Investigate CVE-2026-12345',results:[],summary:'See [PDF1].',agent_steps:['planner'],run_id:'r2',partial:false,plan:['pdf_retrieval'],conflicts:['PDF1 lists CVSS 9.8; NVD lists 7.5.'],citations:[{label:'PDF1',document_id:'a'.repeat(64),document_name:'advisory.pdf',page_number:2,heading:'CVE-2026-12345',excerpt:'The issue is fixed in version 2.0.3.',cve_ids:['CVE-2026-12345'],source_url:null,file_url:'/api/documents/x/file#page=2'}]}
  const sse=`event: agent_completed\ndata: ${JSON.stringify({type:'agent_completed',timestamp:'t',result:response})}\n\n`
  vi.stubGlobal('fetch',vi.fn(async(input:string)=>String(input).includes('/query/stream')?new Response(sse,{status:200}):new Response(JSON.stringify(settings),{status:200})))
  wrap('/analyst')
  fireEvent.change(await screen.findByRole('textbox',{name:'What would you like to investigate?'}),{target:{value:response.query}})
  fireEvent.click(screen.getByRole('button',{name:'Investigate'}))
  expect(await screen.findByText('Source discrepancies')).toBeInTheDocument()
  expect(screen.getByText('The issue is fixed in version 2.0.3.')).toBeInTheDocument()
  expect(screen.getByRole('link',{name:'View page'})).toHaveAttribute('href',`/api/documents/${'a'.repeat(64)}/file#page=2`)
})
