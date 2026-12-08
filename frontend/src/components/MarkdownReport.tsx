import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { safeExternalUrl } from '../lib/api'

export function MarkdownReport({ text }: { text: string }) {
  return (
    <div aria-live="polite" className="mt-6 min-w-0 max-w-full space-y-4 break-words text-sm leading-7 text-slate-200">
      <Markdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: ({ children }) => <h3 className="mt-7 text-xl font-semibold leading-snug text-white first:mt-0">{children}</h3>,
          h2: ({ children }) => <h3 className="mt-7 text-lg font-semibold leading-snug text-white first:mt-0">{children}</h3>,
          h3: ({ children }) => <h4 className="mt-5 font-semibold text-cyan-100">{children}</h4>,
          p: ({ children }) => <p>{children}</p>,
          ul: ({ children }) => <ul className="list-disc space-y-2 pl-5 marker:text-cyan-400">{children}</ul>,
          ol: ({ children }) => <ol className="list-decimal space-y-2 pl-5 marker:text-cyan-400">{children}</ol>,
          li: ({ children }) => <li className="pl-1">{children}</li>,
          strong: ({ children }) => <strong className="font-semibold text-white">{children}</strong>,
          blockquote: ({ children }) => <blockquote className="border-l-2 border-cyan-500 pl-4 text-slate-300">{children}</blockquote>,
          hr: () => <hr className="border-slate-700" />,
          code: ({ children, className }) => <code className={`${className || ''} rounded bg-slate-800 px-1 py-0.5 font-mono text-xs text-cyan-200`}>{children}</code>,
          pre: ({ children }) => <pre className="max-w-full overflow-x-auto rounded-lg border border-slate-700 bg-[#0a1420] p-4 text-xs leading-6">{children}</pre>,
          table: ({ children }) => <div className="max-w-full overflow-x-auto rounded-lg border border-slate-700"><table className="w-full min-w-[680px] border-collapse text-left text-xs leading-5 sm:text-sm">{children}</table></div>,
          thead: ({ children }) => <thead className="bg-slate-800/80 text-slate-100">{children}</thead>,
          tbody: ({ children }) => <tbody className="divide-y divide-slate-700/70">{children}</tbody>,
          tr: ({ children }) => <tr className="align-top even:bg-slate-800/30">{children}</tr>,
          th: ({ children }) => <th className="whitespace-nowrap px-3 py-3 font-semibold">{children}</th>,
          td: ({ children }) => <td className="px-3 py-3 text-slate-300">{children}</td>,
          a: ({ href, children }) => {
            const url = safeExternalUrl(href || '') || (href?.startsWith('/') && !href.startsWith('//') ? href : href?.startsWith('#') ? href : null)
            return url ? <a href={url} target={url.startsWith('http') ? '_blank' : undefined} rel={url.startsWith('http') ? 'noreferrer' : undefined} className="text-cyan-300 underline decoration-cyan-500/50 underline-offset-2 hover:text-cyan-200">{children}</a> : <span>{children}</span>
          },
          img: ({ alt }) => <span>{alt}</span>,
        }}
      >
        {text}
      </Markdown>
    </div>
  )
}
