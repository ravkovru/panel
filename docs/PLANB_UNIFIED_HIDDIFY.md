# Unified Hiddify profile

The ordinary Plan B subscription URL remains the source of truth for all active share-link routes. It is left unchanged for clients that already import it.

When an account has active TrustTunnel access, the cabinet may additionally expose `/sub/<existing-token>/hiddify`. This endpoint validates the same existing subscription token, applies the normal device/HWID registration check, reads the account's encrypted TrustTunnel import record, and returns a sing-box JSON profile with a TrustTunnel outbound appended to the generated active profile. The response is marked `no-store` because it contains proxy credentials.

The generator parses the TrustTunnel deep link using the published TrustTunnel binary TLV format. It only maps settings that can be preserved by Hiddify's TrustTunnel outbound. TLS overrides, custom DNS, disabled IPv6, subscription-refresh links, multiple endpoint addresses, or future protocol versions make the unified profile unavailable rather than silently weakening TLS or changing endpoint behavior. The BoringSSL/no-mimicry TLS profile is kept explicit as `utls.enabled: false`. It also compares the active regular share-link schemes/counts against generated sing-box outbounds and refuses output if an active route would disappear.

`/api/client/me` returns `hiddify_subscription_url` only when TrustTunnel is active and the current protocol inventory is within the known Hiddify sing-box set. Android and web clients prefer that URL for the Hiddify import action and otherwise keep using the ordinary subscription URL. The official TrustTunnel import link remains available as a fallback. Missing or unsupported unified profiles do not affect the user's existing subscription.

Hiddify documents TrustTunnel as a sing-box JSON outbound, while the regular line-based share-link list does not define a `tt://` share-link scheme. Therefore the TrustTunnel deep link must not be appended to the ordinary subscription text.

Production Docker builds must include the generated `dashboard/build/` artifact from the dashboard CI job. The Docker context intentionally excludes dashboard source and dependencies; without that artifact, runtime tries to invoke Bun and startup fails. Verify `dashboard/build/index.html` exists in the image before switching the production unit.
