// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// Runs the demo against the library's TypeScript sources, so its tests need no build: `saml2-sp-nodejs`
// resolves to packages/saml2-sp-nodejs/src/index.ts rather than the package's dist/. Loaded with --import.

import { registerHooks } from 'node:module';

const source = new URL('../../packages/saml2-sp-nodejs/src/index.ts', import.meta.url).href;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'saml2-sp-nodejs') return nextResolve(source, context);
    return nextResolve(specifier, context);
  },
});
