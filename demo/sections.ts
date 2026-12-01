// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The signed-in home's three sections. A tab is a link; ?tab= selects the panel.

export type Tab = 'identity' | 'events' | 'pep';

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function chosenTab(value: string | null): Tab {
  return value === 'events' || value === 'pep' ? value : 'identity';
}

export function tabs(base: string, active: Tab, count = 0): string {
  const tab = (id: Tab, label: string) =>
    `<a class="page-tab" role="tab" href="${base}/?tab=${id}" aria-selected="${id === active}"${id === active ? ' aria-current="page"' : ''}>${label}</a>`;
  return `<nav class="page-tabs" role="tablist" aria-label="Sections">${tab('identity', 'Identity')}${tab('events', `CAEP &amp; RISC events <span class="count" id="signal-count">${count || ''}</span>`)}${tab('pep', 'Policy enforcement')}</nav>`;
}

function cell(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') return esc(JSON.stringify(value));
  return esc(value);
}

/** Public fields of the PEP status. Decision counters nested under another field are still their own rows. */
function rowsOf(status: Record<string, unknown>): string {
  const lines: string[] = [];
  const add = (key: string, value: unknown) => {
    if (value === undefined || typeof value === 'function') return;
    lines.push(`<tr><th>${esc(key)}</th><td>${cell(value)}</td></tr>`);
  };
  for (const [key, value] of Object.entries(status)) {
    add(key, value);
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const nested = value as Record<string, unknown>;
      for (const name of ['decisions', 'allowed', 'refused', 'denied']) {
        if (name in nested && status[name] === undefined) add(name, nested[name]);
      }
    }
  }
  return lines.join('');
}

/**
 * The Policy enforcement panel. `status` is the object the demo already puts on
 * /live-status or /pep-status (the PEP's status()). Nothing means none is configured.
 */
export function policyPanel(status: unknown): string {
  const heading = '<h2>Policy enforcement</h2>';
  if (!status || typeof status !== 'object' || Array.isArray(status)) {
    return `${heading}<p>No policy enforcement point is configured.</p>`;
  }
  return `${heading}<table class="facts">${rowsOf(status as Record<string, unknown>)}</table>`;
}
