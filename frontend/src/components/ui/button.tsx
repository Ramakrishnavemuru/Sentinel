import * as React from 'react'
import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '../../lib/utils'
const variants=cva('inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 disabled:pointer-events-none disabled:opacity-50',{variants:{variant:{default:'bg-cyan-400 text-slate-950 hover:bg-cyan-300',secondary:'bg-slate-800 text-slate-100 hover:bg-slate-700',ghost:'text-slate-300 hover:bg-slate-800 hover:text-white',outline:'border border-slate-700 bg-transparent text-slate-200 hover:bg-slate-800',danger:'bg-red-500/15 text-red-300 hover:bg-red-500/25'},size:{default:'h-10 px-4 py-2',sm:'h-8 px-3',icon:'size-9'}},defaultVariants:{variant:'default',size:'default'}})
export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>,VariantProps<typeof variants>{asChild?:boolean}
export const Button=React.forwardRef<HTMLButtonElement,ButtonProps>(({className,variant,size,asChild=false,...props},ref)=>{const Comp=asChild?Slot:'button';return <Comp className={cn(variants({variant,size,className}))} ref={ref} {...props}/>})
Button.displayName='Button'
