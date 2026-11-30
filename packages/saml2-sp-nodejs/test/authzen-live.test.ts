// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// central against local on a provisioned iya-sts. Registered only when AUTHZEN_LIVE names the settings
// file scripts/live_authzen.py writes. `npm test` does not set that, and does not start iya-sts.

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { ServiceProvider } from '../src/index.ts';
import { TABLE, answerOf, ask, isExpected, phaseOf, requireEngine } from './authzen-support.ts';

const settingsPath = process.env.AUTHZEN_LIVE;

if (settingsPath) {
  describe('authzen live', () => {
    it('central equals local and the table', async () => {
      try {
        await requireEngine();
      } catch (err) {
        assert.fail((err as Error).message);
      }
      const settings = JSON.parse(readFileSync(settingsPath, 'utf8')) as {
        phase: string;
        out?: string;
        saml: Record<string, unknown>;
        peps: Record<string, { name: string; assertionKey: string }>;
      };
      const phase = settings.phase;
      const build = async (mode: string) => {
        const pep = settings.peps[mode];
        assert.ok(pep, mode);
        return ServiceProvider.create({
          ...settings.saml,
          pep: {
            name: pep.name, mode, assertionKey: pep.assertionKey,
            pollIntervalMs: 1000, heartbeatIntervalMs: 5000,
            supportedObligations: TABLE.supportedObligations,
          },
        });
      };
      const central = await build('central');
      const local = await build('local');
      try {
        for (const [mode, sp] of [['central', central], ['local', local]] as const) {
          const pep = sp.pep();
          assert.ok(pep);
          const deadline = Date.now() + 60_000;
          let ready = false;
          while (Date.now() < deadline) {
            const status = pep.status() as { registered?: boolean; holdsPolicy?: boolean; holds_policy?: boolean; lastError?: string };
            const held = !!(status.holdsPolicy || status.holds_policy);
            if (status.registered && (mode === 'central' || held)) {
              ready = true;
              break;
            }
            await new Promise((r) => setTimeout(r, 200));
          }
          assert.equal(ready, true, `the ${mode} PEP did not get ready: ${JSON.stringify(pep.status())}`);
        }
        const mismatches: unknown[] = [];
        let run = 0;
        let equal = 0;
        let expected = 0;
        for (const row of TABLE.cases.filter((item) => phaseOf(item) === phase)) {
          run += 1;
          const c = await ask(central, row);
          const l = await ask(local, row);
          const ca = answerOf(c);
          const la = answerOf(l);
          const same = JSON.stringify(ca) === JSON.stringify(la);
          const want = row.expect as { decision: string; obligations?: Array<{ type: unknown; properties: unknown }> };
          const right = isExpected(ca, want) && isExpected(la, want);
          if (same) equal += 1;
          if (right) expected += 1;
          if (!(same && right)) {
            mismatches.push({ phase, case: row.name, central: ca, centralWhy: c.why(), local: la, localWhy: l.why(), expected: want });
          }
        }
        const report = { phase, casesRun: run, centralEqualsLocal: equal, equalExpected: expected, mismatches };
        if (settings.out) writeFileSync(settings.out, `${JSON.stringify(report, null, 2)}\n`);
        assert.deepEqual(mismatches, [], JSON.stringify(mismatches, null, 2));
      } finally {
        await central.pep()?.stop?.();
        await local.pep()?.stop?.();
      }
    });
  });
}
