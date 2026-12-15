---
title: Running the demo
---

# Running the demo

The demo is a traditional server-rendered web application, [`demo/server.ts`](https://github.com/rcbj/saml2-sp-nodejs/blob/main/demo/server.ts): `node:http`, no framework, run by Node as TypeScript. It signs people in with SP-initiated SAML 2.0 single sign-on through `saml2-sp-nodejs`, against iya-sts.

## 1. Set it up on iya-sts

```sh
npm install
ADMIN_API_CLIENT_SECRET=… SAML_DEMO_USER_PASSWORD=… npm run configure-iya-sts
```

This makes the key pair, both metadata documents and the `idpCa` trust chain in `demo/generated/` and registers the application. See [Setting up iya-sts](configure.md).

## 2. Start it

```sh
docker compose up --build
```

Open <http://localhost:3000> and pick a response binding:

- **HTTP-POST** (the default): iya-sts posts the signed Response, with the assertion encrypted, back through the browser.
- **HTTP-Artifact**: the browser brings back only a reference. The demo's server resolves it with a signed `ArtifactResolve` to iya-sts's artifact resolution service.
- **HTTP-Redirect**: the Response in the query string. The SAML Web SSO profile forbids this for a Response because a signed one rarely fits in a URL. With encryption on, iya-sts's Response is about 20 KB and does not reach the browser. It is there to show that.

The AuthnRequest goes on HTTP-Redirect (`requestBinding` in `demo/saml.json`), signed. Sign in as `saml-demo-user`. The heading is the username, else the NameID. The page also shows the NameID, the binding, the session index, whether the assertion arrived encrypted, and every attribute iya-sts released. With a `pep` section it links `GET /u/<account>/attribute-protected` (allowed when the directory attribute `attr1` is `abc123`) and `/u/<account>/orders/42` (allowed on GET when the sign-in carried an AuthnContextClassRef; any other method is denied), each decided for the account the page is about. `/attribute-protected` and `/orders/42` without an account work when one person is signed in to the browser; with several they answer 409 and ask which. Signed out, both are 401. Signed in, the status is the PEP's: 200 only for a Permit, 403 on a Deny or any failure.

## Several people in one browser

One browser can hold several signed-in people. The account bar at the top of a signed-in page lists them. **Add another account** signs one more person in, and **Sign out of all accounts** ends them all. Each person has their own pages under `/u/<account>/`, where the id is stable for as long as they stay signed in. So two tabs can show two people side by side, and a person signing out never makes another tab show someone else: their old URL says "The account you opened is no longer signed in here."

- **How the browser holds them.** One cookie, `saml2_sp_nodejs_sid`, names an *account set* kept on the server. Each person in it is a session of their own: their own SAML login, attributes, CAEP and RISC events, and live event channel (`/u/<account>/events`, `/u/<account>/api/signals`).
- **Adding a person** sends the AuthnRequest with `ForceAuthn="true"`, so iya-sts asks who is signing in instead of signing the current person in again by single sign-on. A person already in the set is signed in again in their own place.
- **iya-sts must allow it.** With iya-sts's `authn.multipleAccounts` off, signing a second person in to the same browser ends the first person's iya-sts session. iya-sts then sends CAEP `session-revoked` for it, which ends that person's account here too. The setup script turns the setting on (see [Setting up iya-sts](configure.md)).
- **Events stay with their person.** An event about one person reaches only that person's session and tabs. Ending one person's session at iya-sts signs out only their tabs. A `session-revoked` whose IdP session matches no assertion's `SessionIndex` ends the sessions of the person it names (by subject, else email), and nobody else's.
- **Two tabs adding people at once** both finish: each sign-in removes only its own request from the pending cookie and joins the browser's account set, which keeps its id, so neither person is lost whichever response the browser applies last. Each AuthnRequest is answered once; a second Response to it is refused.
- **Two first sign-ins at once.** In a browser with nobody signed in yet, two sign-ins that finish at the same moment keep one person. The other tab says so and asks for that sign-in again, and no session is kept for that person.
- **No planted account list.** Starting a sign-in gives the browser's account set a new id, so an `saml2_sp_nodejs_sid` value from before it reaches nothing. A sign-in that comes back to a different live account set from the one it started from is refused.
- **Many browsers at once.** Every request is served concurrently, and `GET /live-status` says who is signed in to the asking browser only.

Verified on 8081 with two people in one browser and a tab each. A password change for one shows only in that person's tab, and a global logout at iya-sts signs out only that person's tab; the other stays signed in and never reloads.

## Shared Signals: signed out by the identity provider

`demo/saml.json`'s `ssf` block makes the demo a CAEP and RISC receiver. It keeps one poll stream at iya-sts and polls it every three seconds. It authenticates with mutual TLS using the TLS client certificate the realm issued (`ssf.clientCertificate` and `ssf.clientKey`), and falls back to the SP key pair when that pair is absent. That is the default (`"signals"` omitted or `true`). The shipped file keeps the `ssf` block, so this demo receives events. `node scripts/configure-iya-sts.ts` writes the issued pair. `--pep` also writes the embedded PEP. See [Using the iya-sts Remote PEP](remote-pep.md).

Set `"signals": false` to sign in without CAEP or RISC. The service provider still signs in. The demo does not start a receiver, even when the `ssf` block is still there, and it does not contact a transmitter or need transmitter metadata. The setup script then skips the Shared Signals role and scope. The events tab says signals are off.

Once you're signed in, the page has three tabs. **Identity** shows what the SAML assertion said. **Policy enforcement** is four collapsible panes (Decisions, Cached policy, The PEP, and Control plane). Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point. **CAEP & RISC events** shows two things:

- **The Shared Signals stream:** the receiver's state, the stream and its poll endpoint, how it authenticates, every event type it delivers (marked CAEP or RISC), and which of them end the session. A **Request verification event** button asks iya-sts to send the stream's verification event.
- **The event log:** every CAEP and RISC event about this session or its person, plus the verification events this session asked for, newest first. Each entry shows its family, what the demo did ("ended this session", or "recorded; this session continues"), the subject (the person's `urn:uuid:` subject, the IdP session), every member the event carried (`initiating_entity`, `reason_admin`, `credential_type`, …) and its `jti`.

### Events reach the browser within seconds, and only the right browser

The page doesn't reload. Each event is drawn as it arrives: an entry in the log on the events tab, a count on the tab's label, and a notice on the Identity tab. On 8081 an event typically shows within about 3–4 seconds of the change at iya-sts: up to one poll interval (3 s), plus delivery.

- **`GET /events`** is a Server-Sent Events stream. The server sends each event to the session's open tabs as JSON as soon as the receiver has it. Each event carries an `id`; a tab that reconnects (the browser does that by itself) is replayed what it missed.
- **`GET /api/signals?after=<id>`** returns the same events as JSON. The page polls it every 3 seconds if the event stream can't be kept open. A 401 means the session has ended.
- **Isolation:** both read only the requesting session's own log. A session's log holds only the events the receiver matched to that session or its person (by the IdP session or the `urn:uuid:` subject), so one person never receives another person's events. A `verification` event goes only to the session that asked for it, matched by the `state` value the request carried. `stream-updated` changes the stream's status shown on the card, which names nobody.
- **Rendering:** everything an event carries comes from the identity provider, so the page draws it as text, never as HTML. The page's Content-Security-Policy allows only its own script (`/app.js`) and connections back to its own origin.

Verified with two people signed in, in two browsers: a password change for one shows only on that person's page and in their `/api/signals`. A verification request reaches only the page that made it, and ending one person's session at iya-sts signs out only their tab.

Sign in, then do one of these at iya-sts and watch the demo's tab:

- **Sign out** of iya-sts, or end the session on **Monitoring → Sessions**: CAEP `session-revoked` names that IdP session, and the demo session started from it ends.
- **Disable** the user on their **Directory → Users** page: RISC `account-disabled` ends every demo session of that person.
- **Change the user's password**: CAEP `credential-change` is listed on the page, and ends nothing (`endOn` decides which events end sessions).

**Needs iya-sts with #1227 and #1230** (develop 02de0743f or later): #1227 lets an application hold a stored certificate, and #1230 keeps it there when iya-sts writes the application entry (a stream created, a sign-in recorded).

When a session ends, its open tab is told at once over Server-Sent Events (`/events`, read by the static `/app.js`) and goes back to the sign-in page. The session itself is already gone on the server, so a closed tab finds it gone on the next request.

## The container

The image carries `demo/generated/idp-ca.pem`, the iya-sts listener CA trust chain `idpCa` names, from build time (`COPY demo demo`; `.dockerignore` admits only that file from `demo/generated`). Run `configure-iya-sts` before `docker compose up --build`, and rebuild after running it against a different iya-sts. The key, the certificate and both metadata documents are never in the image: `demo/generated/` is mounted read-only at `/app/demo/generated` for them, which also puts the host's copy of the chain over the image's.

The container uses the **host's network**, so that `https://localhost:8081`, which the demo's server dials to resolve an artifact, is the same address inside it as in the browser. On Docker Desktop, turn on host networking (**Settings → Resources → Network**).

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | The port the demo listens on. A loopback `entityId` and `acsUrl` in `demo/saml.json` follow it. Re-run `configure-iya-sts` after changing `PORT`, so iya-sts registers that port. |
| `SAML_CONFIG` | `demo/saml.json` | Another configuration file. |
| `SESSION_SECRET` | random per start | Signs the pending-request cookie. Set it to keep sign-ins in flight across a restart. |

To run it without a container: `npm run build && npm start`.

## How it handles the browser

- **`/events` and `/api/signals`** answer only for the sessions of the account set the `saml2_sp_nodejs_sid` cookie names (see above).
- **`saml2_sp_nodejs_pending`** holds the outstanding AuthnRequest ids (the last three, so two tabs can sign in at once) and the account set they started from, HMAC-signed, `Path=/` so that `/login` keeps the other tabs' requests, for ten minutes. It is `SameSite=None; Secure`, because the HTTP-POST binding brings the browser back with a **cross-site POST**, on which a `Lax` cookie is not sent. Browsers treat `http://localhost` as secure, so this works locally. A deployment needs HTTPS.
- **`saml2_sp_nodejs_sid`** names the browser's account set, `SameSite=Lax; HttpOnly`, set after the Response is accepted. Each session in it ends no later than the identity provider's `SessionNotOnOrAfter`.
- **The cookie names carry the repository's name**, so two demos on one host (different ports, one browser) do not overwrite each other's cookies: browsers do not separate cookies by port.
- The pages send a strict Content-Security-Policy. The POST-binding page is the one with a script, the auto-submit, allowed by a per-request nonce, and its `form-action` names only the identity provider. It also has a real submit button.
- A refused sign-in shows the `SamlError` code and message. That is for the demo: a production application logs it and tells the person only that sign-in failed.
