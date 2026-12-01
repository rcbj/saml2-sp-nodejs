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

type Status = Record<string, unknown>;

function isRecord(value: unknown): value is Status {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function blank(value: unknown): boolean {
  return value === null || value === undefined || value === '';
}

/** Flat counter, or `decisions[nestedKey]` when that flat field is absent. An object is not a count. */
function counter(status: Status, flatKey: string, nestedKey: string): unknown {
  const direct = status[flatKey];
  if (!blank(direct) && !isRecord(direct)) return direct;
  const nested = status.decisions;
  if (!isRecord(nested)) return undefined;
  const value = nested[nestedKey];
  return !blank(value) && !isRecord(value) ? value : undefined;
}

function text(value: unknown): string {
  if (blank(value)) return '—';
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '—';
  if (typeof value === 'string') return value;
  return '—';
}

/** `value` is milliseconds. `ago` is a time already past; otherwise it is still to come. */
function duration(value: unknown, ago: boolean): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  const s = Math.max(0, Math.floor(value / 1000));
  if (s === 0) return ago ? 'just now' : 'now';
  const body = s < 120 ? `${s} s` : s < 7200 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return ago ? `${body} ago` : `in ${body}`;
}

function micros(value: unknown): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  if (value >= 1000) return `${(value / 1000).toFixed(1)} ms`;
  return `${value} µs`;
}

function row(label: string, value: string): string {
  return `<tr><th>${esc(label)}</th><td>${esc(value)}</td></tr>`;
}

function pane(id: string, title: string, rows: Array<[string, string]>): string {
  return `<details class="card pane" id="${id}" open><summary><h2>${esc(title)}</h2></summary><table class="facts">${rows.map(([label, value]) => row(label, value)).join('')}</table></details>`;
}

function problemPane(status: Status): string {
  const messages: string[] = [];
  for (const key of ['lastError', 'problems']) {
    const value = status[key];
    if (typeof value === 'string' && value !== '' && !messages.includes(value)) messages.push(value);
  }
  if (messages.length === 0) return '';
  return `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary>${messages.map((message) => `<p class="problem">${esc(message)}</p>`).join('')}</details>`;
}

/**
 * The Policy enforcement panel. `status` is the object the demo already puts on
 * /live-status or /pep-status (the PEP's status()). Nothing means none is configured.
 */
export function policyPanel(status: unknown): string {
  const heading = '<h2>Policy enforcement</h2>';
  if (!isRecord(status)) return `${heading}<p>No policy enforcement point is configured.</p>`;
  const local = status.mode === 'local';
  const decisions: Array<[string, string]> = [
    ['Decisions', text(counter(status, 'decisions', 'total'))],
    ['Allowed', text(counter(status, 'allowed', 'allowed'))],
    ['Denied', text(counter(status, 'refused', 'denied'))],
    ['Unavailable (no decision; refused)', text(status.unavailable)],
    ['Stopped by an obligation', text(status.undischargeable)],
    ['Mean time per decision', micros(status.meanDecisionMicros)],
    ['Slowest decision', micros(status.maxDecisionMicros)],
  ];
  if (!local) decisions.push(['Permit cache', `${text(status.permitCacheEntries)} held, ${text(status.permitCacheHits)} answered from it`]);
  const policy: Array<[string, string]> = [
    ['Policies held', local ? text(status.policyCount) : '— (central mode: iya-sts decides)'],
    ['Last policy update', duration(status.sincePolicyUpdateMs, true)],
    ['Last pull (changed or not)', duration(status.sinceLastPullMs, true)],
    ['Next scheduled pull', duration(status.untilNextPullMs, false)],
    ['Pulls', `${text(status.pulls)} (${text(status.pullsChanged)} brought changes, ${text(status.pullFailures)} failed)`],
    ['Policy-change events', `${text(status.eventsReceived)} acted on, ${text(status.eventsIgnored)} for another PEP; last ${duration(status.sinceLastEventMs, true)}`],
    ['Catalogue claims sent', text(status.catalogueSubjectProperties)],
  ];
  if (local) policy.push(['Policy set version', text(status.syncToken)]);
  policy.push(['Catalogue version', text(status.catalogueToken)]);
  const up = duration(status.uptimeMs, false).replace(/^in /, '');
  const thePep: Array<[string, string]> = [
    ['Name', text(status.name)],
    ['Mode', text(status.mode)],
    ['Application', text(status.application)],
    ['iya-sts', text(status.pdpUrl)],
    ['Registered', text(status.registered)],
    ['Running', `${text(status.running)} (up ${up})`],
    ['Policy-change events on the stream', text(status.eventStream)],
    ['Protocol version', text(status.protocolVersion)],
    ['Key thumbprint', text(status.keyThumbprint)],
  ];
  const control: Array<[string, string]> = [
    ['Heartbeats', `${text(status.heartbeats)} (${text(status.heartbeatFailures)} failed)`],
    ['Last heartbeat', duration(status.sinceLastHeartbeatMs, true)],
    ['Next heartbeat', duration(status.untilNextHeartbeatMs, false)],
    ['Registrations', text(status.registrations)],
    ['Decision records', `${text(status.recordsQueued)} queued, ${text(status.recordsShipped)} sent, ${text(status.recordsDropped)} dropped`],
  ];
  return heading + problemPane(status)
    + pane('pep-decisions', 'Decisions', decisions)
    + pane('pep-cached-policy', 'Cached policy', policy)
    + pane('pep-the-pep', 'The PEP', thePep)
    + pane('pep-control-plane', 'Control plane', control);
}
