// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// XML signatures: verifying the identity provider's enveloped signatures, and signing this service
// provider's own messages. xml-crypto does the canonicalization and the cryptography; this file decides
// what is acceptable around it.
//
// THE RULE AGAINST SIGNATURE WRAPPING: once a signature verifies, the element is read from the XML
// that was actually signed (xml-crypto's getSignedReferences()), never from the document it arrived in.
// A forged element placed beside the signed one is then simply not in what is read. On top of that, a
// signature is accepted only as an enveloped signature of its own parent: exactly one Reference, whose
// URI is the parent's ID, with only the enveloped and canonicalization transforms, and a document with
// two elements sharing an ID is refused before any of it.

import type { KeyObject, X509Certificate } from 'node:crypto';
import { SignedXml } from 'xml-crypto';
import { SamlError } from './errors.ts';
import { DIGEST_METHODS, SIGNATURE_METHODS, digestMethodFor, useSigningAlgorithms, useVerificationAlgorithms } from './xml-algorithms.ts';
import { NS, attr, child, children, serialize } from './xml.ts';

const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const EXC_C14N_COMMENTS = 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';
const C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

/**
 * The SignatureMethod URIs accepted: rsa-sha256/384/512, ecdsa-sha256/384, ml-dsa-44/65/87 and
 * slh-dsa-sha2-128s (see xml-algorithms.ts). SHA-1 and HMAC are refused.
 */
export const SIGNATURE_ALGORITHMS: readonly string[] = SIGNATURE_METHODS;
const TRANSFORMS = new Set([ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N]);
const CANONICALIZATIONS = new Set([EXC_C14N, EXC_C14N_COMMENTS, C14N]);

export const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

/** Whether `el` carries an enveloped signature as a direct child. */
export function isSigned(el: Element): boolean {
  return children(el, NS.ds, 'Signature').length > 0;
}

/**
 * Verifies the enveloped signature on `el` against the identity provider's certificates, and returns
 * the XML that was signed (the element, canonicalized, without its signature). Returns undefined when
 * `el` carries no signature. Throws `signature` on any other outcome.
 *
 * @param xml  The whole document `el` is in, as text: xml-crypto verifies against the text.
 */
export function verifySigned(xml: string, el: Element, certs: readonly X509Certificate[], what: string): string | undefined {
  const sigEl = child(el, NS.ds, 'Signature');
  if (!sigEl) return undefined;
  const id = attr(el, 'ID');
  if (!id) throw new SamlError('signature', `${what} is signed but has no ID for the signature to refer to`);

  const signedInfo = child(sigEl, NS.ds, 'SignedInfo');
  if (!signedInfo) throw new SamlError('signature', `${what}'s signature has no SignedInfo`);
  const algorithmOf = (parent: Element, local: string) => {
    const el = child(parent, NS.ds, local);
    return el ? attr(el, 'Algorithm') ?? '' : '';
  };
  const c14n = algorithmOf(signedInfo, 'CanonicalizationMethod');
  if (!CANONICALIZATIONS.has(c14n)) throw new SamlError('signature', `${what}'s signature uses the canonicalization ${c14n || '(none)'}, which is refused`);
  const sigAlg = algorithmOf(signedInfo, 'SignatureMethod');
  if (!SIGNATURE_ALGORITHMS.includes(sigAlg)) throw new SamlError('signature', `${what}'s signature uses ${sigAlg || '(none)'}, which is refused (accepted: RSA-SHA256/384/512, ECDSA-SHA256/384/512, ML-DSA-44/65/87, SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s; never SHA-1)`);
  const refs = children(signedInfo, NS.ds, 'Reference');
  if (refs.length !== 1) throw new SamlError('signature', `${what}'s signature has ${refs.length} references; exactly one is accepted`);
  const ref = refs[0]!;
  if (attr(ref, 'URI') !== `#${id}`) throw new SamlError('signature', `${what}'s signature refers to ${attr(ref, 'URI') ?? '(nothing)'}, not to ${what} itself (#${id})`);
  const digest = algorithmOf(ref, 'DigestMethod');
  if (!Object.hasOwn(DIGEST_METHODS, digest)) throw new SamlError('signature', `${what}'s signature digests with ${digest || '(none)'}, which is refused`);
  const transforms = child(ref, NS.ds, 'Transforms');
  for (const t of transforms ? children(transforms, NS.ds, 'Transform') : []) {
    const alg = attr(t, 'Algorithm') ?? '';
    if (!TRANSFORMS.has(alg)) throw new SamlError('signature', `${what}'s signature uses the transform ${alg || '(none)'}, which is refused`);
  }
  if (!certs.length) throw new SamlError('signature', `no signing certificate is known for the identity provider, so ${what} cannot be verified`);

  let reason = 'the signature does not verify';
  for (const cert of certs) {
    // getCertFromKeyInfo returns null so the certificate a message carries is never used: only the
    // identity provider's own certificates, from its metadata, are.
    const sig = new SignedXml({ publicCert: cert.toString(), getCertFromKeyInfo: () => null });
    // This library's own methods replace xml-crypto's: each checks the certificate's key type first.
    useVerificationAlgorithms(sig);
    sig.loadSignature(serialize(sigEl));
    try {
      if (sig.checkSignature(xml)) {
        const signed = sig.getSignedReferences();
        if (signed.length !== 1) throw new SamlError('signature', `${what}'s signature covered ${signed.length} elements`);
        return signed[0]!;
      }
    } catch (err) {
      if (err instanceof SamlError) throw err;
      reason = (err as Error).message;
    }
  }
  throw new SamlError('signature', `${what}'s signature does not verify against the identity provider's certificate: ${reason}`);
}

/**
 * Signs a message this service provider sends (an AuthnRequest on the POST binding, an ArtifactResolve,
 * its metadata) with an enveloped signature placed right after its `<saml:Issuer>` (or first in the
 * root, for metadata), where the schema wants it: exclusive C14N, one Reference to the root's ID, the
 * method `signatureMethod` (from {@link signatureMethodFor}) and the digest {@link digestMethodFor} pairs with it.
 */
export function signEnveloped(xml: string, id: string, key: KeyObject, certificate: X509Certificate, signatureMethod = RSA_SHA256): string {
  const sig = new SignedXml({
    privateKey: key.export({ type: 'pkcs8', format: 'pem' }),
    publicCert: certificate.toString(),
    signatureAlgorithm: signatureMethod,
    canonicalizationAlgorithm: EXC_C14N,
  });
  useSigningAlgorithms(sig);
  sig.addReference({
    xpath: `/*[@ID='${id}']`,
    transforms: [ENVELOPED, EXC_C14N],
    digestAlgorithm: digestMethodFor(signatureMethod),
  });
  const issuerFirst = /^<\?xml[^>]*>\s*<[^>]*EntityDescriptor\b/.test(xml) || /^<[^>]*EntityDescriptor\b/.test(xml);
  sig.computeSignature(xml, {
    prefix: 'ds',
    location: issuerFirst ? { reference: '/*', action: 'prepend' } : { reference: "/*/*[local-name(.)='Issuer']", action: 'after' },
  });
  return sig.getSignedXml();
}
