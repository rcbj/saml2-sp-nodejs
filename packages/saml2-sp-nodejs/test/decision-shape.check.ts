// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// A compile-time check, run by `npm test` (tsconfig.check.json): this library's `Decision` and
// `Obligation` are iya-pep's, member for member. A change to the package's shape fails here.

import type { Decision as PackageDecision, Obligation as PackageObligation } from 'iya-pep';
import type { Decision, Obligation } from '../src/index.ts';

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
type Members<T> = { [K in keyof T]: T[K] };

export const sameDecision: Same<Members<PackageDecision>, Members<Decision>> = true;
export const sameObligation: Same<PackageObligation, Obligation> = true;
export const sameKeys: Same<keyof PackageDecision, keyof Decision> = true;
