// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The one error a Security Event Token's signature check raises, and the strict base64url both JOSE
// providers decode with.

import { SamlError } from '../errors.ts';

export const fail = (message: string, cause?: unknown): SamlError => new SamlError('signature', message, cause === undefined ? undefined : { cause });

/** Strict base64url (RFC 7515 section 2): no padding, nothing outside the alphabet, no stray trailing bits. */
export const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw fail(`the JWS ${what} is not base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw fail(`the JWS ${what} is not canonical base64url`);
  return bytes;
};
