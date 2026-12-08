import { useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { ArrowRight, CheckCircle2, ExternalLink, FileText, FileUp, Search, ShieldCheck, Trash2 } from 'lucide-react'
import { api, documentFileUrl, safeExternalUrl, uploadPDF, type PDFDocument } from '../lib/api'
import { Button } from '../components/ui/button'
import { Card } from '../components/ui/card'
import { Empty, ErrorBox, Loading, PageHeader } from '../components/common'

const fieldClass='mt-2 w-full rounded-lg border border-slate-700 bg-[#0b1420] px-3 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-400'

export default function Documents(){
  const client=useQueryClient()
  const documents=useQuery({queryKey:['documents'],queryFn:()=>api<PDFDocument[]>('/documents')})
  const input=useRef<HTMLInputElement>(null)
  const [files,setFiles]=useState<File[]>([])
  const [sourceUrl,setSourceUrl]=useState('')
  const [vendor,setVendor]=useState('')
  const [publicationDate,setPublicationDate]=useState('')
  const [dragging,setDragging]=useState(false)
  const [uploading,setUploading]=useState(false)
  const [deleting,setDeleting]=useState<string|null>(null)
  const [progress,setProgress]=useState('')
  const [error,setError]=useState('')

  function select(next:FileList|null){
    if(!next)return
    const selected=Array.from(next)
    const invalid=selected.find(file=>!file.name.toLowerCase().endsWith('.pdf')||file.size>20*1024*1024)
    if(invalid){setError('Choose PDF files smaller than 20 MB each.');return}
    setError('');setFiles(selected)
  }
  function onFileChange(event:ChangeEvent<HTMLInputElement>){select(event.target.files)}
  function onDrop(event:DragEvent<HTMLDivElement>){event.preventDefault();setDragging(false);select(event.dataTransfer.files)}
  async function submit(event:FormEvent){
    event.preventDefault()
    if(!files.length||uploading)return
    setUploading(true);setError('');setProgress('')
    let completed=0
    try{
      for(const file of files){
        setProgress(`Processing ${completed+1} of ${files.length}: ${file.name}`)
        const result=await uploadPDF(file,{source_url:sourceUrl.trim(),vendor:vendor.trim(),publication_date:publicationDate})
        completed+=1
        setProgress(result.already_indexed?`${file.name} was already indexed.`:`Indexed ${result.document.chunks} passages from ${file.name}${result.document.ocr_pages?` (${result.document.ocr_pages} OCR pages)`:''}.`)
        await client.invalidateQueries({queryKey:['documents']})
      }
      setFiles([])
      if(input.current)input.current.value=''
    }catch(cause){setError(`${completed} of ${files.length} files completed. ${cause instanceof Error?cause.message:'Upload failed'}`)}
    finally{setUploading(false)}
  }
  async function remove(document:PDFDocument){
    if(!window.confirm(`Remove ${document.filename} and its indexed passages?`))return
    setDeleting(document.document_id);setError('')
    try{await api(`/documents/${document.document_id}`,{method:'DELETE'});await client.invalidateQueries({queryKey:['documents']});setProgress(`Removed ${document.filename}.`)}
    catch(cause){setError(cause instanceof Error?cause.message:'Could not remove document')}
    finally{setDeleting(null)}
  }
  const totalPassages=documents.data?.reduce((sum,document)=>sum+document.chunks,0)||0
  return <>
    <PageHeader eyebrow="Your evidence library" title="Upload CVE PDFs" description="Index vendor advisories and CVE documents as page-aware passages for the AI Analyst. Scanned pages use OCR."/>
    <div className="mb-6 grid gap-4 sm:grid-cols-3">
      <Card className="p-5"><p className="text-xs uppercase tracking-widest text-slate-500">Documents</p><p className="mt-3 text-3xl font-semibold text-white">{documents.data?.length??'—'}</p></Card>
      <Card className="p-5"><p className="text-xs uppercase tracking-widest text-slate-500">Searchable passages</p><p className="mt-3 text-3xl font-semibold text-white">{totalPassages.toLocaleString()}</p></Card>
      <Card className="flex items-center gap-3 p-5"><ShieldCheck className="text-cyan-400" size={24}/><p className="text-sm text-slate-300">PDF evidence stays separate from official NVD records.</p></Card>
    </div>
    <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_350px]">
      <Card className="p-6">
        <div className="flex items-center gap-3"><FileUp className="text-cyan-400" size={20}/><h2 className="text-lg font-semibold text-white">Add documents</h2></div>
        <p className="mt-2 text-sm text-slate-400">PDFs up to 20 MB and 60 pages. Select several files to process them in order.</p>
        <form className="mt-6" onSubmit={submit}>
          <div role="button" tabIndex={0} aria-label="Choose PDF files" onClick={()=>input.current?.click()} onKeyDown={event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();input.current?.click()}}} onDragOver={event=>{event.preventDefault();setDragging(true)}} onDragLeave={()=>setDragging(false)} onDrop={onDrop} className={`cursor-pointer rounded-xl border-2 border-dashed px-6 py-10 text-center transition ${dragging?'border-cyan-400 bg-cyan-400/10':'border-slate-700 bg-[#0a1420] hover:border-cyan-500/50'}`}>
            <FileText className="mx-auto text-cyan-400" size={32}/>
            <p className="mt-4 font-medium text-slate-200">Drop PDFs here or browse files</p>
            <p className="mt-2 text-xs text-slate-500">Text PDFs and scanned PDFs are supported</p>
            <input ref={input} aria-label="PDF files" className="sr-only" type="file" accept=".pdf,application/pdf" multiple onChange={onFileChange}/>
          </div>
          {files.length>0&&<div className="mt-4 rounded-lg border border-slate-700 p-4"><p className="text-xs uppercase tracking-widest text-slate-500">Selected files</p><ul className="mt-3 space-y-2 text-sm text-slate-300">{files.map(file=><li key={`${file.name}-${file.lastModified}`} className="flex justify-between gap-3"><span className="truncate">{file.name}</span><span className="shrink-0 text-slate-500">{(file.size/1024/1024).toFixed(1)} MB</span></li>)}</ul></div>}
          <div className="mt-6 grid gap-4 sm:grid-cols-2">
            <label className="text-sm text-slate-300">Vendor <span className="text-slate-500">(optional)</span><input className={fieldClass} value={vendor} onChange={event=>setVendor(event.target.value)} maxLength={100} placeholder="e.g. Apache"/></label>
            <label className="text-sm text-slate-300">Publication date <span className="text-slate-500">(optional)</span><input className={fieldClass} value={publicationDate} onChange={event=>setPublicationDate(event.target.value)} type="date"/></label>
            <label className="text-sm text-slate-300 sm:col-span-2">Original source URL <span className="text-slate-500">(optional)</span><input className={fieldClass} value={sourceUrl} onChange={event=>setSourceUrl(event.target.value)} type="url" placeholder="https://vendor.example/advisory"/></label>
          </div>
          <div className="mt-6 flex flex-wrap items-center gap-4"><Button type="submit" disabled={!files.length||uploading}><FileUp size={16}/>{uploading?'Processing PDFs…':`Upload ${files.length||''} PDF${files.length===1?'':'s'}`}</Button><p className="text-xs text-slate-500">Files remain in the local app data volume.</p></div>
          {progress&&<p role="status" className="mt-5 flex items-start gap-2 rounded-lg border border-teal-500/25 bg-teal-500/10 p-3 text-sm text-teal-200"><CheckCircle2 size={16} className="mt-0.5 shrink-0"/>{progress}</p>}
          {error&&<p role="alert" className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{error}</p>}
        </form>
      </Card>
      <div className="space-y-5">
        <Card className="p-6"><p className="eyebrow">How indexing works</p><ol className="mt-4 space-y-4 text-sm text-slate-300"><li><span className="font-semibold text-cyan-300">01</span> Extract text from each page; OCR image-only pages.</li><li><span className="font-semibold text-cyan-300">02</span> Split into passages and retain page, CVE ID, vendor, and date.</li><li><span className="font-semibold text-cyan-300">03</span> Embed passages in a separate Weaviate collection.</li><li><span className="font-semibold text-cyan-300">04</span> Retrieve passages during analyst queries and cite their pages.</li></ol></Card>
        <Card className="p-6"><div className="flex items-center gap-2"><Search size={18} className="text-cyan-400"/><h2 className="font-semibold text-white">Ask about your PDFs</h2></div><p className="mt-3 text-sm leading-6 text-slate-400">Once indexed, ask the AI Analyst about a CVE or product. Answers show the matching PDF pages and flag differences from official records.</p><Link className="link-inline mt-5" to="/analyst">Open AI Analyst <ArrowRight size={14}/></Link></Card>
      </div>
    </div>
    <div className="mt-8"><div className="mb-4 flex items-center justify-between"><div><p className="eyebrow">Indexed library</p><h2 className="mt-1 text-xl font-semibold text-white">Your documents</h2></div></div>
      {documents.isLoading?<Loading/>:documents.error?<ErrorBox message={documents.error.message}/>:documents.data?.length?<div className="grid gap-3 lg:grid-cols-2">{documents.data.map(document=><Card key={document.document_id} className="p-5"><div className="flex gap-3"><FileText className="mt-1 shrink-0 text-cyan-400" size={20}/><div className="min-w-0 flex-1"><h3 className="truncate font-semibold text-white">{document.filename}</h3><p className="mt-1 text-xs text-slate-500">{document.pages} pages · {document.chunks} passages{document.ocr_pages?` · ${document.ocr_pages} OCR pages`:''}</p><div className="mt-3 flex flex-wrap gap-2">{document.cve_ids.slice(0,6).map(id=><span key={id} className="rounded border border-cyan-400/20 bg-cyan-400/10 px-2 py-1 font-mono text-xs text-cyan-300">{id}</span>)}{document.cve_ids.length>6&&<span className="text-xs text-slate-500">+{document.cve_ids.length-6} more</span>}</div><p className="mt-3 text-xs text-slate-500">{document.vendor||'Vendor unknown'} · {document.publication_date||'Publication date unknown'}</p><div className="mt-4 flex flex-wrap gap-4 text-xs"><a className="link-inline" href={documentFileUrl(document.document_id)} target="_blank" rel="noreferrer">Open PDF <ExternalLink size={12}/></a>{document.source_url&&safeExternalUrl(document.source_url)&&<a className="link-inline" href={safeExternalUrl(document.source_url)!} target="_blank" rel="noreferrer">Original source <ExternalLink size={12}/></a>}<Button variant="ghost" size="sm" disabled={deleting===document.document_id} onClick={()=>void remove(document)}><Trash2 size={13}/> Remove</Button></div></div></div></Card>)}</div>:<Empty title="No PDFs indexed" message="Upload a CVE PDF to make its passages available to the AI Analyst."/>}
    </div>
  </>
}
