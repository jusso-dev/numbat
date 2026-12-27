import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Connections } from './Connections'

describe('Connections', () => {
  it('lists each system and what it is sent', () => {
    render(
      <Connections
        sample={false}
        connections={[{ hosts: ['graph.microsoft.com', 'api.security.microsoft.com'], purpose: 'Reading Microsoft 365 settings', sends: 'Read requests only' }]}
      />,
    )
    expect(screen.getByText('graph.microsoft.com, api.security.microsoft.com')).toBeInTheDocument()
    expect(screen.getByText('Sends: Read requests only.')).toBeInTheDocument()
  })

  it('says so when there are none', () => {
    render(<Connections sample={false} connections={[]} />)
    expect(screen.getByText(/does not contact any other system/)).toBeInTheDocument()
  })
})
