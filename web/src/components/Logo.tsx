import { useId } from 'react'

/** A numbat, face on. The same drawing is in public/favicon.svg, docs/images and internal/brand. */
const FACE = 'M32 57.500c-3.200 0-5.300-2.300-7-7C22 42 15.200 37.500 15.200 28 15.200 20 22.500 15.800 32 15.800S48.800 20 48.800 28c0 9.500-6.800 14-9.800 22.500-1.700 4.700-3.800 7-7 7z'
const EAR = 'M17.200 25.500C12.300 19 11.200 10.500 14.300 7.300c3.300-3.300 10 1.700 12.700 10z'
const STRIPE = 'M12 22.500C19.500 23.500 25.300 28.700 28.600 37.300c1.500 4 2.300 8 2.500 11.700C28 43.300 24.300 39 20 35.700 17 33.400 14.300 31.800 12 31z'
const FLIP = 'matrix(-1 0 0 1 64 0)'

function Head({ face, mark }: { face: string; mark: string }) {
  const clip = useId()
  return (
    <>
      <clipPath id={clip}>
        <path d={FACE} />
      </clipPath>
      <g className={face}>
        <path d={EAR} />
        <path d={EAR} transform={FLIP} />
        <path d={FACE} />
      </g>
      <g clipPath={`url(#${clip})`} className={mark}>
        <path d={STRIPE} />
        <path d={STRIPE} transform={FLIP} />
      </g>
      <ellipse cx="32" cy="53.200" rx="3.900" ry="3.200" className={mark} />
    </>
  )
}

export function LogoMark({ className = 'h-7 w-7' }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden className={`shrink-0 ${className}`}>
      <rect width="64" height="64" rx="14" className="fill-ochre" />
      <Head face="fill-cream" mark="fill-navy" />
    </svg>
  )
}

/** The same head, very large and cut off by the edge, behind the sign-in panel. */
export function LogoBackdrop({ className = '' }: { className?: string }) {
  return (
    <svg viewBox="8 4 48 56" aria-hidden className={`pointer-events-none absolute ${className}`}>
      <Head face="fill-navy-2" mark="fill-navy" />
    </svg>
  )
}
