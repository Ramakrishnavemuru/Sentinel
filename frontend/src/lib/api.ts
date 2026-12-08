export type Severity='CRITICAL'|'HIGH'|'MEDIUM'|'LOW'|'UNKNOWN'|'NONE'
export type Patch={cve_id:string;vendor:string|null;product:string|null;affected_versions:string[];fixed_versions:string[];patch_available:boolean|null;verification_status:string;official_advisory_url:string|null;workarounds:string[];recommended_action:string;sources:string[];checked_at:string|null;kev:boolean;priority:string}
export type CVE={cve_id:string;description:string;cvss_score:number|null;severity:Severity;affected_software:string[];published_date:string|null;mitigation:string|null;references:string[];patch:Patch|null;version_applicability?:'affected'|'not_affected'|'unknown'|null}
export type CVEPage={items:CVE[];total:number;page:number;page_size:number}
export type Overview={total:number;severity:Record<string,number>;recent:CVE[];ingestion_status:string;last_ingested_at:string|null}
export type Trend={date:string;count:number}
export type AgentRun={run_id:string;query:string;status:string;started_at:string;completed_at:string|null;duration_ms:number|null;plan:string[];tools:{tool:string;status:string;duration_ms?:number;cve_count?:number;error?:string}[];result_count:number;error:string|null}
export type Settings={llm_provider:'anthropic'|'openai'|'groq';default_top_k:number;default_severity:Severity|null;ingest_limit:number;ingest_days_back:number;api_connected:boolean;llm_configured:boolean}
export type PDFCitation={label:string;document_id:string;document_name:string;page_number:number;heading:string|null;excerpt:string;cve_ids:string[];source_url:string|null;file_url:string}
export type PDFDocument={document_id:string;filename:string;source_url:string|null;vendor:string|null;publication_date:string|null;cve_ids:string[];pages:number;chunks:number;ocr_pages:number;created_at:string}
export type PDFUploadResponse={document:PDFDocument;already_indexed:boolean}
export type QueryResult={query:string;results:CVE[];summary:string;agent_steps:string[];run_id:string|null;partial:boolean;plan:string[];citations:PDFCitation[];conflicts:string[]}
export type SSEEvent={type:string;timestamp:string;[key:string]:unknown}
const base=import.meta.env.VITE_API_URL || '/api'
export function documentFileUrl(documentId:string,page=1){return `${base}/documents/${encodeURIComponent(documentId)}/file#page=${page}`}
export async function uploadPDF(file:File,metadata:{source_url?:string;vendor?:string;publication_date?:string}):Promise<PDFUploadResponse>{
  const body=new FormData();body.append('file',file)
  for(const [key,value] of Object.entries(metadata))if(value)body.append(key,value)
  const response=await fetch(`${base}/documents/upload`,{method:'POST',body})
  if(!response.ok){let detail='PDF upload failed';try{const result=await response.json();if(typeof result.detail==='string')detail=result.detail}catch{}throw new Error(detail)}
  return response.json() as Promise<PDFUploadResponse>
}
export async function api<T>(path:string,init?:RequestInit):Promise<T>{
  const response=await fetch(`${base}${path}`,{...init,headers:{'Content-Type':'application/json',...init?.headers}})
  if(!response.ok){let detail='Request failed';try{const body=await response.json();detail=typeof body.detail==='string'?body.detail:detail}catch{}throw new Error(detail)}
  return response.json() as Promise<T>
}
export function safeExternalUrl(value:string){try{const url=new URL(value);return url.protocol==='https:'||url.protocol==='http:'?url.href:null}catch{return null}}
export async function streamQuery(body:{query:string;top_k:number;severity_filter?:Severity|null},onEvent:(event:SSEEvent)=>void,signal:AbortSignal){
  const response=await fetch(`${base}/query/stream`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal})
  if(!response.ok)throw new Error(`Stream failed (${response.status})`)
  if(!response.body)throw new Error('Streaming is unavailable in this browser')
  const reader=response.body.getReader();const decoder=new TextDecoder();let buffer=''
  try{
    while(true){const {done,value}=await reader.read();if(done)break;buffer+=decoder.decode(value,{stream:true}).replace(/\r\n/g,'\n');let boundary=buffer.indexOf('\n\n');while(boundary>=0){const block=buffer.slice(0,boundary);buffer=buffer.slice(boundary+2);const line=block.split('\n').find(x=>x.startsWith('data: '));if(line){try{onEvent(JSON.parse(line.slice(6)) as SSEEvent)}catch{}}boundary=buffer.indexOf('\n\n')}}
  }finally{reader.releaseLock()}
}
