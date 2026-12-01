// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
// The signed-in home's three tabs, and the policy panel's facts, without starting the demo.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { policyPanel, tabs } from '../demo/sections.ts';

const server = readFileSync(new URL('../demo/server.ts', import.meta.url), 'utf8');

describe('the signed-in home tabs', () => {
  it('lists Identity, CAEP and RISC events, and Policy enforcement', () => {
    const html = tabs('/u/abc', 'identity', 0);
    assert.match(html, /<nav class="page-tabs" role="tablist" aria-label="Sections">/);
    assert.match(html, /href="\/u\/abc\/\?tab=identity" aria-selected="true"/);
    assert.match(html, />Identity<\/a>/);
    assert.match(html, /href="\/u\/abc\/\?tab=events" aria-selected="false"/);
    assert.match(html, /CAEP &amp; RISC events <span class="count" id="signal-count"><\/span>/);
    assert.match(html, /href="\/u\/abc\/\?tab=pep" aria-selected="false"/);
    assert.match(html, />Policy enforcement<\/a>/);
    assert.match(tabs('/u/abc', 'events', 3), /id="signal-count">3</);
    assert.match(tabs('/u/abc', 'pep'), /tab=pep" aria-selected="true"/);
  });

  it('says when no policy enforcement point is configured', () => {
    const html = policyPanel(undefined);
    assert.match(html, /<h2>Policy enforcement<\/h2>/);
    assert.match(html, /No policy enforcement point is configured\./);
    assert.doesNotMatch(html, /<table/);
    assert.doesNotMatch(policyPanel(null), /<table/);
  });

  it('shows the status fields, including decisions, allowed, and refused or denied', () => {
    const html = policyPanel({ name: 'demo', mode: 'local', decisions: 4, allowed: 3, refused: 1, lastError: null });
    assert.match(html, /<h2>Policy enforcement<\/h2>/);
    assert.match(html, /<table class="facts">/);
    assert.match(html, /id="pep-decisions"/);
    assert.match(html, /id="pep-cached-policy"/);
    assert.match(html, /id="pep-the-pep"/);
    assert.match(html, /id="pep-control-plane"/);
    assert.match(html, /<tr><th>Name<\/th><td>demo<\/td><\/tr>/);
    assert.match(html, /<tr><th>Mode<\/th><td>local<\/td><\/tr>/);
    assert.match(html, /<tr><th>Decisions<\/th><td>4<\/td><\/tr>/);
    assert.match(html, /<tr><th>Allowed<\/th><td>3<\/td><\/tr>/);
    assert.match(html, /<tr><th>Denied<\/th><td>1<\/td><\/tr>/);
    const nested = policyPanel({ decisions: { total: 2, allowed: 1, denied: 1 } });
    assert.match(nested, /<tr><th>Decisions<\/th><td>2<\/td><\/tr>/);
    assert.match(nested, /<tr><th>Allowed<\/th><td>1<\/td><\/tr>/);
    assert.match(nested, /<tr><th>Denied<\/th><td>1<\/td><\/tr>/);
    assert.doesNotMatch(nested, /\[object Object\]/);
    assert.doesNotMatch(nested, /"total"/);
  });

  it('keeps the verification button and does not acknowledge with that phrase', () => {
    assert.match(server, /Request verification event/);
    assert.match(server, /class="log-item"/);
    assert.doesNotMatch(server, /verification event requested/i);
  });
});
