# Plan B subscriptions, SMTP, and client delivery — execution prompt

## Mission

Act as a staff-level engineer owning the end-to-end customer journey across the Plan B backend, admin panel, website, and Android app. Make the smallest safe changes that make subscriptions easy to install, preserve every currently active connection protocol, keep credentials private, and allow operators to manage email and feature switches without redeploying for routine settings.

## Product contract

1. A customer's existing account and entitlement remain the single source of truth. Never create a second VPN identity to add a protocol or bind email.
2. Preserve the existing subscription URL and every currently active protocol in its response. Do not replace, filter, or reorder away an active route just to simplify an importer.
3. Prefer Hysteria2 as the main route and VLESS as a secondary route where the upstream subscription exposes them. TrustTunnel is an optional route, not a reason to remove a working route.
4. Offer one Hiddify import action only when the backend can produce a valid, account-scoped Hiddify-compatible profile containing all currently active supported routes. Hiddify accepts TrustTunnel in sing-box JSON; a `tt://` deep link is not itself a normal share-link line. Preserve the official TrustTunnel handoff as a fallback.
5. Keep provider credentials and customer import URLs out of logs, analytics, test output, source control, and cache keys. Mark credential-bearing responses `Cache-Control: no-store`; never expose stored SMTP passwords in GET responses.
6. SMTP and payment switches stay off until the provider/domain is verified and end-to-end checks pass. A preset may populate host/port/TLS only; it must not invent login credentials, sender identity, SPF/DKIM records, or DMARC policy.
7. Do not promise any protocol is unblockable. Improve operational resilience through independent endpoints/providers, health checks, documented recovery, expiry/revocation, and an honest route hierarchy.

## Engineering requirements

- Inspect the current schemas, auth path, subscription generation, admin controls, Android model/actions, deployment instructions, and production state before editing.
- Extend existing subscription generation paths instead of creating a second entitlement or bypassing subscription-token validation.
- If building a unified profile, validate the TrustTunnel deep-link format against its published specification and convert only fields that Hiddify's shipped sing-box core can represent faithfully. If a field cannot be represented, fail closed and keep the normal subscription plus TrustTunnel's official import path.
- Parse routes from authoritative current configuration; never infer node addresses or protocol credentials from display text.
- Ensure API response additions are backward-compatible and optional; Android/site clients must gracefully fall back to the current subscription and official TrustTunnel import.
- Keep SMTP settings encrypted at rest and write-only for passwords. Test mail only to the configured verified sender; do not enable login automatically after a successful test.
- DNS changes require provider-issued records from the verified SMTP service account. Add only those exact records and preserve existing SPF policy by merging, not overwriting.
- Remove only demonstrably dead code. Avoid broad cleanup that risks changing subscription rendering or migrations.
- Add focused tests for parsing, route preservation, account isolation, cache headers, and fallback behavior. Run relevant backend checks, dashboard typecheck/build, Android debug build, and real UI smoke checks when credentials/environment allow.
- Review `git diff`, secret scanning, and production auth flags before push/deploy. Use the repository's existing branch/release process; do not force push or silently deploy with a known account lockout risk.

## Definition of done

- The same immutable account sees the same active Hysteria2/VLESS routes in its ordinary subscription and Android cabinet.
- When TrustTunnel is active and fully representable, one Hiddify import loads a profile containing all current Hiddify-supported routes plus TrustTunnel; otherwise the UI clearly offers the old subscription and official TrustTunnel handoff.
- Admin can enter SMTP host, port, username, password, sender, and TLS mode; secrets remain encrypted and never appear in reads or logs.
- Sender DNS has the exact provider-authorized records; production test mail arrives; email binding/login remains an explicit operator-controlled switch.
- Changes are reviewed, built, verified, committed, pushed, and deployed only after production authentication continuity and rollback are confirmed.
- Report completed changes, commit IDs, verification evidence, deployment state, and external prerequisites plainly.
