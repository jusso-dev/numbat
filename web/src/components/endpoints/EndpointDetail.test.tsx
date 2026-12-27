import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { Principal } from '../../lib/types'
import { EndpointDetail } from './EndpointDetail'

const admin = { permissions: ['devices:write', 'heal:plan'] } as unknown as Principal

function show(os: string, osName: string, kind = 'application', command = '', update = {}) {
  vi.spyOn(api, 'deviceDetail').mockResolvedValue({
    device: {
      id: 'd', hostname: 'SRV-01', os, os_name: osName, os_version: '', os_build: '', rollout_ring: 'canary', auto_heal_permitted: true, auto_heal_opt_in: false, tags: [], benchmarks: [], local_admins: [], software: [],
      hardware: { manufacturer: 'Dell', model: 'R660' }, security_posture: { listening_ports: [], failed_sections: ['encryption'] }, last_seen_at: new Date().toISOString(),
    },
    problems: [],
    update_command: command,
    updates: [{ key: 'k', software: 'Linux kernel', kind, update_to: '2', cves: 1, exploited: [], endpoints: [{ installed: '1', cves: 1, exploited: 0, due_at: new Date().toISOString() }], ...update }],
  } as unknown as Awaited<ReturnType<typeof api.deviceDetail>>)
  render(<EndpointDetail id="d" principal={admin} onBack={() => {}} onChanged={async () => {}} onRemoved={async () => {}} />)
}

describe('EndpointDetail', () => {
  beforeEach(() => vi.restoreAllMocks())

  it.each([
    ['Ubuntu 24.04.5 LTS', 'sudo apt update && sudo apt upgrade'],
    ['Rocky Linux 9.9 (Blue Onyx)', 'sudo dnf upgrade --refresh'],
  ])('gives one command for every update on %s', async (name, command) => {
    show('linux', name, 'application', command)
    expect(await screen.findByText(command)).toBeInTheDocument()
    expect(screen.getByText(/Auto-Heal only changes Windows endpoints/)).toBeInTheDocument()
    expect(screen.queryByLabelText(/Allow Auto-Heal/)).toBeNull()
  })

  it('says to restart when the update is already installed', async () => {
    show('linux', 'Ubuntu 24.04.5 LTS', 'restart', 'sudo apt upgrade')
    expect(await screen.findByText(/Restart the endpoint/)).toBeInTheDocument()
    expect(screen.queryByText(/sudo apt/)).toBeNull()
  })

  it('says why Auto-Heal cannot update an app, instead of offering it', async () => {
    const onPlan = vi.fn()
    show('windows', 'Windows Server 2022', 'application', '', { winget_id: 'Google.Chrome', by_hand: 'Winget is not installed on it' })
    expect(await screen.findByText('Auto-Heal cannot do this here: Winget is not installed on it.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /with Auto-Heal/ })).toBeNull()
    expect(onPlan).not.toHaveBeenCalled()
  })

  it('does not call a setting off when its agent could not read it', async () => {
    show('windows', 'Windows Server 2022')
    expect((await screen.findByText('Disk encryption')).nextSibling).toHaveTextContent('Could not be read')
    expect(screen.getByText('Firewall').nextSibling).toHaveTextContent('Off')
  })

  it('offers Auto-Heal on Windows', async () => {
    show('windows', 'Windows Server 2022')
    expect(await screen.findByLabelText(/Allow Auto-Heal/)).toBeChecked()
    expect(screen.queryByText(/sudo/)).toBeNull()
  })

  it('waits for one choice of domain before it takes the next, so that neither is lost', async () => {
    show('windows', 'Windows 11 Enterprise')
    let done = () => {}
    const update = vi.spyOn(api, 'updateDevice').mockImplementation(() => new Promise((r) => { done = () => r({} as Awaited<ReturnType<typeof api.updateDevice>>) }))
    fireEvent.click(await screen.findByLabelText('Privileged environments'))
    expect(update).toHaveBeenCalledWith('d', { domains: ['privileged-environments'] })
    expect(screen.getByLabelText('User devices')).toBeDisabled()
    done()
    await waitFor(() => expect(screen.getByLabelText('User devices')).toBeEnabled())
  })
})
