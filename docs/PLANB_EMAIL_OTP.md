# Plan B email OTP rollout

Email codes are sent through an authenticated outbound SMTP submission relay. The backend does not accept inbound mail and does not run a public mailbox service.

## Settings and owner controls

The owner can manage the relay and access switches in PasarGuard under **Settings → Plan B access**. SMTP values entered there are encrypted in `client_app_settings` with AES-GCM and the backend HMAC key; the API never returns the password. Legacy deployments can still provide SMTP values through protected server credentials:

- `CLIENT_AUTH_ENABLED`
- `CLIENT_AUTH_HMAC_SECRET`
- `CLIENT_AUTH_SMTP_HOST`
- `CLIENT_AUTH_SMTP_PORT`
- `CLIENT_AUTH_SMTP_USERNAME`
- `CLIENT_AUTH_SMTP_PASSWORD`
- `CLIENT_AUTH_SMTP_FROM`
- `CLIENT_AUTH_SMTP_STARTTLS`

The selected relay must explicitly authorize the sender before live delivery is enabled. The admin page keeps SMTP separate from provider toggles: email login and profile binding cannot be enabled until complete TLS SMTP settings are present.

The admin page includes an optional SMTP2GO preset (`mail.smtp2go.com`, port `587`, STARTTLS) that fills only the relay transport fields. The owner must provide SMTP credentials, verify the sender/domain with the provider, and publish the provider-issued DNS records. The preset does not save credentials, send mail, or enable email login by itself. SMTP2GO supports STARTTLS on port 587 and recommends port 2525 where outbound filtering blocks common SMTP ports; implicit TLS uses port 465. Availability from the production host must still be verified with the admin test-send flow.

The server exposes email login only when the backend is enabled, the HMAC key and complete SMTP settings are present, TLS is enabled (STARTTLS or implicit TLS on port 465), and the owner has sent a successful test from the admin page. The test goes to the configured sender address; it confirms that the relay accepted the message, so also check the inbox and spam folder. The admin panel encrypts SMTP credentials before storing them. Legacy SMTP credentials belong in read-only systemd credentials mounted at `/run/secrets`; do not store them in an ordinary `.env`, image, repository, command line, or logs.

The sender domain must be authorized by the selected relay. Open SMTP2GO **Sending → Sender Domains**, add the chosen domain, and copy the exact record names, types, and values it issues into the authoritative DNS zone in SprintHost. Do not substitute generic SPF/DKIM values: SMTP2GO may use provider-specific CNAMEs, and an existing SPF record must be merged rather than replaced. Add a DMARC TXT record only after choosing the monitoring/enforcement policy and a reporting mailbox, if reports are wanted. An outbound SMTP relay does not require an MX record; a reply-to mailbox does. A PTR record exists for the current Power host, but that alone does not establish sender-domain alignment or inbox delivery. The last checked public DNS state had no SPF or DMARC TXT records for `ravicom.ru` or `planb.ravicom.ru`; confirm again after publishing because DNS may change independently.

## Cutover gate

Do not enable email login or binding until the test message arrives and the full staging checks pass: correct code, wrong code, expired code, resend interval, rate limit, concurrent verification, repeat login, and account continuity. For a Telegram-only account, the owner must first open that existing authenticated account, request an email code, and confirm it in that same session. The backend then links the `email` identity to the existing immutable account UUID; it never searches by name or PasarGuard note and never creates a second VPN user for that link.

The current production configuration does not contain Plan B SMTP settings. Until those are supplied through the protected credential mechanism and verified in staging, `email_enabled` must remain false. Do not deploy the Telegram-off backend before that gate: production currently has one Telegram-only account.
