import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { fakeBackend } from './api';
import { bundledCatalog } from './i18n/bundled';
import { messageIds, type CatalogSource } from './i18n';
import { Root } from './Root';
import { TABS } from './tabs/registry';

const EN = [
  'Overview',
  'Diagnostics',
  'Monitors',
  'Tools',
  'Connection',
  'Wi-Fi',
  'History and events',
  'Comparisons',
  'Reports',
  'Settings',
];
const PL = [
  'Przegląd',
  'Diagnostyka',
  'Monitory',
  'Narzędzia',
  'Połączenie',
  'Wi-Fi',
  'Historia i zdarzenia',
  'Porównania',
  'Raporty',
  'Ustawienia',
];

function source(systemLocales: string[]): CatalogSource {
  return { kind: 'bundled', load: () => Promise.resolve(bundledCatalog(systemLocales)) };
}

async function navLabels() {
  const nav = await screen.findByRole('navigation');
  return (
    within(nav)
      .getAllByRole('button')
      // The tabs only, not the screenshot button below them (S17).
      .filter((button) => !button.hasAttribute('data-capture'))
      .map((button) => button.textContent)
  );
}

describe('sidebar', () => {
  it('has the 10 tabs from DESIGN §11.1', () => {
    expect(TABS.map((tab) => tab.id)).toEqual([
      'overview',
      'diagnostics',
      'monitors',
      'tools',
      'connection',
      'wifi',
      'history',
      'comparisons',
      'reports',
      'settings',
    ]);
  });

  it('shows English labels on an English system', async () => {
    render(<Root source={source(['en-US'])} backend={fakeBackend()} />);
    expect(await navLabels()).toEqual(EN);
    expect(document.documentElement.lang).toBe('en');
  });

  it('shows Polish labels on a Polish system', async () => {
    render(<Root source={source(['pl-PL'])} backend={fakeBackend()} />);
    expect(await navLabels()).toEqual(PL);
  });

  it('falls back to English on a system language without translation', async () => {
    render(<Root source={source(['ja-JP'])} backend={fakeBackend()} />);
    expect(await navLabels()).toEqual(EN);
  });

  it('switches language in Settings without reloading and remembers it', async () => {
    render(<Root source={source(['en-US'])} backend={fakeBackend()} />);
    const nav = await screen.findByRole('navigation');
    fireEvent.click(within(nav).getByRole('button', { name: 'Settings' }));

    const select = await screen.findByLabelText('Language', { selector: 'input' });
    fireEvent.click(select);
    // The dropdown animates in; jsdom keeps it display:none, hence `hidden: true`.
    const options = await screen.findAllByRole('option', { hidden: true });
    fireEvent.click(options.find((option) => option.textContent === 'Polski')!);

    expect(await navLabels()).toEqual(PL);
    // Same DOM node: the UI was re-rendered, not reloaded.
    expect(screen.getByRole('navigation')).toBe(nav);
    expect(localStorage.getItem('lagtrail.language')).toBe('pl');
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Ustawienia');
  });

  it('every tab label and description exists in English and Polish', () => {
    const catalog = bundledCatalog(['en']);
    for (const code of ['en', 'pl']) {
      const ids = messageIds(catalog.languages.find((l) => l.code === code)!.resources);
      for (const tab of TABS) {
        expect(ids, `${code}: ${tab.labelId}`).toContain(tab.labelId);
        expect(ids, `${code}: ${tab.descriptionId}`).toContain(tab.descriptionId);
      }
    }
  });
});
