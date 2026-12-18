// Settings → Updates on a fake backend (S25, ADR 028). The acceptance: nothing is checked
// unless the user asks (or turns on the daily check), a build without the key never checks,
// and .deb/.rpm installs leave installing to the package manager.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { fakeBackend, type FakeBackend } from '../../api';
import type { CatalogSource } from '../../i18n';
import { bundledCatalog } from '../../i18n/bundled';
import { Root } from '../../Root';
import type { UpdatesView } from './updates';

const source = (): CatalogSource => ({
  kind: 'bundled',
  load: () => Promise.resolve(bundledCatalog(['en-US'])),
});

function status(over: Partial<UpdatesView> = {}): UpdatesView {
  return {
    configured: true,
    currentVersion: '1.0.0',
    settings: { channel: 'stable', autoCheck: false },
    install: 'self-update',
    lastCheck: null,
    pending: null,
    installed: null,
    releasesPage: 'https://github.com/example/lagtrail/releases',
    ...over,
  };
}

/** A backend whose update state changes like the real one's. */
function updatesBackend(initial: UpdatesView, found: string | null = '1.1.0'): FakeBackend {
  let view = initial;
  return fakeBackend({
    updates_status: () => view,
    updates_save: (args) => {
      view = {
        ...view,
        settings: {
          channel: args.channel as 'stable' | 'beta',
          autoCheck: args.autoCheck as boolean,
        },
      };
      return view;
    },
    updates_check: () => {
      view = {
        ...view,
        pending: found,
        lastCheck: { atMs: Date.UTC(2026, 11, 18, 10), available: found, error: null },
      };
      return {
        update: found ? { version: found, date: '2026-12-18T10:00:00Z', notes: null } : null,
        status: view,
      };
    },
    updates_install: () => {
      view = { ...view, installed: view.pending, pending: null };
      return view;
    },
    updates_restart: () => null,
    updates_open_releases: () => null,
  });
}

async function openUpdates() {
  const nav = await screen.findByRole('navigation');
  fireEvent.click(within(nav).getByRole('button', { name: 'Settings' }));
  const title = await screen.findByRole('heading', { name: 'Updates' });
  const section = within(title.closest('.mantine-Paper-root') as HTMLElement);
  // The status arrives after the heading.
  await section.findByText(/Installed version|desktop app only/);
  return section;
}

const commands = (backend: FakeBackend) => backend.calls.map((c) => c.command);

describe('updates', () => {
  it('never checks on its own and explains what a check sends', async () => {
    const backend = updatesBackend(status());
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    expect(section.getByText('Installed version: 1.0.0')).toBeTruthy();
    expect(section.getByText(/sends no identifier/)).toBeTruthy();
    expect(section.getByRole('switch', { name: /Check automatically/ })).toHaveProperty(
      'checked',
      false,
    );
    expect(commands(backend)).not.toContain('updates_check');
  });

  it('a build without the update key cannot check', async () => {
    const backend = updatesBackend(status({ configured: false }));
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    expect(section.getByText('This copy does not update itself')).toBeTruthy();
    expect(section.getByRole('button', { name: 'Check now' })).toHaveProperty('disabled', true);
    expect(section.getByRole('switch', { name: /Check automatically/ })).toHaveProperty(
      'disabled',
      true,
    );
    fireEvent.click(section.getByRole('button', { name: 'Open the releases page' }));
    await waitFor(() => expect(commands(backend)).toContain('updates_open_releases'));
  });

  it('saves the channel and the automatic check', async () => {
    const backend = updatesBackend(status());
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    fireEvent.click(section.getByText('Beta'));
    await waitFor(() =>
      expect(backend.calls.find((c) => c.command === 'updates_save')?.args).toEqual({
        channel: 'beta',
        autoCheck: false,
      }),
    );
    fireEvent.click(section.getByRole('switch', { name: /Check automatically/ }));
    await waitFor(() =>
      expect(backend.calls.filter((c) => c.command === 'updates_save').at(-1)?.args).toEqual({
        channel: 'beta',
        autoCheck: true,
      }),
    );
  });

  it('checks, installs and asks for a restart', async () => {
    const backend = updatesBackend(status());
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    fireEvent.click(section.getByRole('button', { name: 'Check now' }));
    expect(await section.findByText('Version 1.1.0 is available')).toBeTruthy();
    expect(section.getByText(/Last checked/)).toBeTruthy();
    fireEvent.click(section.getByRole('button', { name: 'Download and install' }));
    expect(await section.findByText('Version 1.1.0 is installed')).toBeTruthy();
    fireEvent.click(section.getByRole('button', { name: 'Restart now' }));
    await waitFor(() => expect(commands(backend)).toContain('updates_restart'));
  });

  it('says when the version is the latest', async () => {
    const backend = updatesBackend(status(), null);
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    fireEvent.click(section.getByRole('button', { name: 'Check now' }));
    expect(await section.findByText('You have the latest version.')).toBeTruthy();
  });

  it('leaves .deb and .rpm installs to the package manager', async () => {
    const backend = updatesBackend(status({ install: 'package-manager' }));
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    fireEvent.click(section.getByRole('button', { name: 'Check now' }));
    expect(await section.findByText(/install the update with your package manager/)).toBeTruthy();
    expect(section.queryByRole('button', { name: 'Download and install' })).toBeNull();
  });

  it('shows why a check failed', async () => {
    const backend = fakeBackend({
      updates_status: () => status(),
      updates_check: () => {
        throw { code: 'update-check-failed', detail: 'error sending request' };
      },
    });
    render(<Root source={source()} backend={backend} />);
    const section = await openUpdates();
    fireEvent.click(section.getByRole('button', { name: 'Check now' }));
    expect(
      await section.findByText('The update check failed. Check the connection and try again.'),
    ).toBeTruthy();
    expect(section.getByText('error sending request')).toBeTruthy();
  });

  it('is explained when the backend has no updater', async () => {
    render(<Root source={source()} backend={fakeBackend()} />);
    const section = await openUpdates();
    expect(await section.findByText('Updates are available in the desktop app only.')).toBeTruthy();
  });
});
