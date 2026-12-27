import { render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import App from './App'
import { severityTone } from './components/ui'

describe('Numbat Command Desk App', () => {
  it('renders sovereign sign-in screen with local RBAC demo personas when unauthenticated', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('/api/v1/auth/config')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              local_demo_auth_enabled: true,
              entra_oidc_enabled: false,
              entra_tenant_id: '',
              role_matrix: {},
              demo_personas: [
                {
                  id: 'demo-admin',
                  email: 'claire.henderson@southerncross.gov.au',
                  display_name: 'Claire Henderson',
                  role: 'admin',
                  title: 'Head of Cyber Security (Admin)',
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      return Promise.resolve(new Response(JSON.stringify({ error: 'unauthenticated' }), { status: 401 }))
    })
    vi.stubGlobal('fetch', fetchMock)

    render(<App />)

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Numbat' })).toBeInTheDocument()
    })
    expect(screen.getByText('Claire Henderson')).toBeInTheDocument()
    expect(screen.getByText('Find what is vulnerable, and fix it')).toBeInTheDocument()
  })

  it('maps semantic severity and status strings to restrained tones', () => {
    expect(severityTone('extreme')).toBe('red')
    expect(severityTone('overdue')).toBe('red')
    expect(severityTone('due_soon')).toBe('amber')
    expect(severityTone('dry_run_planned')).toBe('blue')
    expect(severityTone('compliant')).toBe('green')
  })
})
