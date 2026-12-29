// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The standard JOSE provider: panva's jose verifies the JWS, with the key src/ssf/jws.ts chose from the
// transmitter's JWKS. jose parses the token again itself, and is told to accept exactly the one
// algorithm the header names (`algorithms`), so it refuses anything else on its own as well.
// jose has no plugin interface, so the algorithms it does not support are routed to the iya provider
// before jose is called (src/crypto/algorithms.ts).

import { compactVerify, errors, importJWK, type JWK } from 'jose';
import type { JoseProvider, JwsCheck } from './providers.ts';

export const standardJose: JoseProvider = Object.freeze({
  verify: async (check: JwsCheck): Promise<boolean> => {
    // importJWK ignores `use` and checks the key against the algorithm (kty, crv, an AKP key's alg).
    const key = await importJWK({ ...check.jwk } as JWK, check.alg);
    try {
      await compactVerify(check.token, key, { algorithms: [check.alg] });
      return true;
    } catch (err) {
      if (err instanceof errors.JWSSignatureVerificationFailed) return false;
      throw err;
    }
  },
});
