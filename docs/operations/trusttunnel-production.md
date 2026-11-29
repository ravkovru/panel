# TrustTunnel production endpoint

## Current deployment

- Endpoint host: `77.238.230.141` (`power-vdsina`)
- Public client address: `v1115183.hosted-by-vdsina.com:9443`
- Transport: TLS over HTTP/2 on TCP 9443
- Endpoint release: TrustTunnel 1.3.1, pinned by SHA-256
- Credential API: HTTPS on TCP 9444, allowed by UFW only from backend `93.183.90.120`
- Backend feature flag: billing remains disabled until a payment provider and tariff are configured
- Existing Hysteria2 and HAProxy listeners are left intact; TrustTunnel does not use or route through their ports

This endpoint is an additional connection option. The service was checked end to end from the backend host using the official TrustTunnel Client 1.3.0: the client connected, opened a SOCKS listener, and fetched `https://example.com` through the tunnel (HTTP 200). A temporary credential was created, converted to the Hiddify TrustTunnel outbound format, and revoked. The public listener negotiates HTTP/2 and presents the configured certificate. On a Mac with another VPN active, the TrustTunnel CLI selected `en0` and timed out during TLS; a `curl` request bound to `en0` also timed out, while the same request through the active VPN interface `utun4` returned HTTP/2 200. This points to interface selection/routing on that Mac, not a failed endpoint. Mobile-client behavior and connectivity on customer networks still need validation. No VPN protocol can be guaranteed to remain reachable on every network.

## Files and services

- Endpoint files: `/opt/trusttunnel/`
- Managed client credentials: `/opt/trusttunnel/managed/credentials.toml`
- Access agent: `/opt/trusttunnel-agent/`
- Agent environment: `/etc/trusttunnel-agent/agent.conf`
- Encrypted agent bearer token: `/etc/credstore.encrypted/trusttunnel-agent-token.cred`
- Endpoint and agent units: `trusttunnel-endpoint.service`, `trusttunnel-agent.service`
- Certificate synchronization: `trusttunnel-sync-cert.service` and `.timer`

The agent and endpoint run as the unprivileged `trusttunnel` account. The agent only edits the managed credential file, atomically replaces it, and signals the single configured endpoint process. Do not put the bearer token in this repository or in an environment file.

The certificate is copied from the existing Hysteria ACME certificate without changing its owner or permissions. The six-hour systemd timer checks for renewed certificate material and restarts only the TrustTunnel services when it changes. Verify the timer with:

```sh
systemctl list-timers trusttunnel-sync-cert.timer
systemctl status trusttunnel-endpoint.service trusttunnel-agent.service
```

## Firewall

- TCP 9443: public TrustTunnel HTTP/2 listener
- TCP 9444: agent API, source restricted to `93.183.90.120`
- Hysteria2 UDP ports and existing TCP 443 SNI routes remain independent

Do not expose 9444 publicly or point a public reverse proxy at it. Rotate the token by creating a new encrypted credential on both hosts, installing it with `LoadCredentialEncrypted`, and restarting both systemd services.

## Reprovisioning

The sanitized endpoint configuration, units, timer, and certificate-sync script live under `tools/trusttunnel_agent/deploy/`. Before deploying a new TrustTunnel release, verify its official release digest, configuration compatibility, CLI link output, and Hiddify parser support. Keep the billing switch off until payment processing and at least one reviewed tariff are configured.
