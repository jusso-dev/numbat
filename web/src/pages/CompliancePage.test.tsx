import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CompliancePage } from './CompliancePage'

afterEach(() => vi.unstubAllGlobals())

function show(windows: number) {
  const matrix = [{ code: 'P5', name: 'Restrict Administrative Privileges', achieved_ml: 'ML0', target_ml: 'ML1', levels: ['gap', 'gap', 'gap'], evidence_summary: 'x', next_action: 'y', requirements: [] }]
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify({ windows_endpoints: windows, essential_eight_overall_ml: 'ML0', essential_eight_matrix: matrix, frameworks: [] }), { status: 200 }))))
  render(<CompliancePage canPlanHeal onPlanBenchmarkFix={() => {}} onInspectAttackPaths={() => {}} />)
}

describe('CompliancePage', () => {
  it('offers a Windows fix when there is a Windows endpoint', async () => {
    show(1)
    expect(await screen.findByRole('button', { name: 'Turn on Windows LAPS' })).toBeInTheDocument()
  })

  it('does not when there is none', async () => {
    show(0)
    expect(await screen.findByRole('button', { name: 'See attack paths' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Turn on Windows LAPS' })).toBeNull()
  })
})
