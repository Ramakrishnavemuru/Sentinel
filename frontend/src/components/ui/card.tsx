import type { HTMLAttributes } from 'react'
import { cn } from '../../lib/utils'
export function Card({className,...props}:HTMLAttributes<HTMLDivElement>){return <div className={cn('rounded-xl border border-slate-800/90 bg-[#101925] shadow-[0_12px_36px_rgba(0,0,0,.12)]',className)} {...props}/>}
