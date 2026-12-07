# Contact form for Guénola SAHUT

This service accepts the contact form from the static website and sends one plain-text UTF-8 email to a fixed recipient. It uses an external SMTP relay for all mail delivery. The visitor's email address goes in the Reply-To header.

The service runs as one static Go binary and uses the Go standard library. The container runs as a non-root user.

## HTTP endpoints

- `GET /sante` returns `200 OK` when the service can handle HTTP requests. It does not check the relay.
- `POST /contact` accepts a UTF-8 form with media type `application/x-www-form-urlencoded`. Send `nom`, `email`, `sujet` and `message`. The `telephone` field is optional. Leave the honeypot field empty. If Turnstile is enabled, include `cf-turnstile-response`.
- A browser form submission receives a `303 See Other` redirect to the configured success or error page. Create both redirect pages on the static website before deployment.
- To receive JSON, set `Accept: application/json`. The response contains a French `message`. Status codes are `200` for success, `400` for an invalid form, `403` for a rejected origin, `413` for a large request, `415` for an unsupported format, `429` for the rate limit and `503` if verification or delivery fails. A browser can read the JSON response from an allowed origin.

The error redirect sets the `raison` query parameter to one of these values:

| Value | Meaning |
| --- | --- |
| `limite` | The visitor reached the request limit. |
| `quota` | The service reached the global send limit. |
| `invalide` | The service rejected the origin or form, or Turnstile rejected the token. |
| `indisponible` | The verification service or the mail relay could not handle the request. |

The service accepts up to 200 characters in the name and subject, 50 in the telephone number and 5000 in the message. Keep the name, subject and telephone number on one line. A CRLF line break in the message counts as one character. Use a single email address without a display name. Use the ASCII form of an international domain name.

The default request body limit is 131072 bytes after form encoding. A message of 5000 characters can use up to 20000 UTF-8 bytes and 60000 bytes after percent encoding. The remaining space covers the other fields, the Turnstile token of up to 2048 bytes before encoding, and the field names and separators.

## Configuration

Set these environment variables. Copy `.env.example` to `.env` for Docker Compose. Keep `.env` private.

| Variable | Default | Description |
| --- | --- | --- |
| `LISTEN_ADDRESS` | `:8080` | Set the HTTP listen address and port. |
| `ALLOWED_ORIGINS` | Required | List the origins of the form pages, separated by commas. Use the scheme, host and optional port. Omit the trailing slash. The service uses Referer only when Origin is absent. |
| `TRUSTED_PROXIES` | Empty | List trusted proxy IP addresses or CIDR ranges, separated by commas. Include the reverse proxy address as seen by the service. An empty value ignores X-Forwarded-For and triggers a startup warning. |
| `SUCCESS_URL` | Required | Set the full URL of the success page. Its origin must be allowed. |
| `ERROR_URL` | Required | Set the full URL of the error page. Its origin must be allowed. The service sets the `raison` query parameter. |
| `HONEYPOT_FIELD` | `site_web` | Set the name of the hidden field. Use the same name in the HTML form. The service rejects a filled or repeated field. |
| `TURNSTILE_SECRET` | Empty | Set the secret for the site's Turnstile widget. Enable Turnstile in production. An empty value disables verification and triggers a startup warning. The verified token must match the form's hostname. |
| `REQUEST_BODY_LIMIT_BYTES` | `131072` | Limit the encoded request body size in bytes. Use an integer from 1 to 1048576. |
| `RATE_LIMIT_REQUESTS` | `5` | Set the number of attempts per IPv4 address or IPv6 /64 prefix in each window. Attempts from an allowed origin count even when the form is invalid. |
| `RATE_LIMIT_WINDOW` | `1h` | Set the duration of a rate limit window. Use Go duration syntax, for example `30m` or `1h`. |
| `SEND_LIMIT_PER_HOUR` | `50` | Limit SMTP attempts across all clients in any one-hour period. Use an integer from 1 to 100000. |
| `SEND_LIMIT_PER_DAY` | `200` | Limit SMTP attempts across all clients in any 24-hour period. Use an integer from 1 to 100000. |
| `SMTP_HOST` | Required | Set the hostname or IP address of the SMTP relay. Use the name on the TLS certificate. |
| `SMTP_PORT` | Depends on the TLS mode | Set the relay port. The defaults are `587` for STARTTLS, `465` for implicit TLS and `25` for plaintext. |
| `SMTP_TLS_MODE` | `starttls` | Set `starttls` or `implicit`. Both require TLS 1.2 or later and validate the relay certificate. Use `plaintext` only with a local test relay. |
| `SMTP_ALLOW_PLAINTEXT` | `false` | Set `true` to permit `SMTP_TLS_MODE=plaintext` in a local test. Clear both SMTP credentials in this mode. |
| `SMTP_USERNAME` | Required with TLS | Set the SMTP username from the relay provider. The service supports PLAIN and LOGIN authentication over TLS. |
| `SMTP_PASSWORD` | Required with TLS | Set the SMTP password from the relay provider. |
| `MAIL_FROM` | Required | Set an address on the site domain that the relay authorises, for example `formulaire@guenola-sahut.fr`. |
| `MAIL_TO` | Required | Set the single address that receives all submissions. |
| `MAIL_SUBJECT_PREFIX` | `[Site] ` | Set the prefix for the email subject. Quote the value in `.env` to preserve a trailing space. |

## Deploy behind a reverse proxy

1. Copy `.env.example` to `.env`. Set the relay credentials, recipient and website URLs. The example uses Mailjet and the test website.
2. Run `docker compose up --build -d`. The example publishes the service on `127.0.0.1:8080`. Keep that port private. The container uses a read-only root filesystem and a 64 MiB memory limit.
3. Configure an HTTPS virtual host on the reverse proxy. Forward HTTP to `127.0.0.1:8080`. The following Nginx location belongs in the virtual host that already handles HTTPS.

   ```nginx
   location / {
       proxy_pass http://127.0.0.1:8080;
       proxy_set_header X-Forwarded-For $remote_addr;
   }
   ```

4. Set `TRUSTED_PROXIES` to the reverse proxy address as seen by the service. The example uses a Docker bridge with subnet `172.30.54.0/28` and gateway `172.30.54.1`. The service sees that gateway when the host proxy connects through the published port. The example environment file trusts only that address. If the subnet conflicts with another network, select a free subnet and change the gateway and `TRUSTED_PROXIES` together. If another proxy sits in front of Nginx, configure Nginx to recover the visitor address only from that proxy. The service reads the forwarded chain from right to left until it reaches the first untrusted address.
5. Apply the environment changes with `docker compose up -d`. Check `GET /sante` through the proxy. Submit the form from the allowed website and confirm that the email arrives.
6. For production, set the allowed origin and redirect URLs to the production website. Enable Turnstile in production. Add the test origin only if the same service must still accept test submissions.

## Switch SMTP provider

1. Verify the sending domain with the new provider. Use the relay hostname, port, TLS mode and credentials that it supplies.
2. Change `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS_MODE`, `SMTP_USERNAME` and `SMTP_PASSWORD`. Change `MAIL_FROM` if the provider authorises a different sender. Mailjet, Brevo, Scaleway Transactional Email and Amazon SES use the same configuration.
3. Ask the project owner for an explicit decision before any DNS change. Once approved, manually update the sending domain's SPF and DKIM records as required by the new provider. Preserve existing SPF authorisations and leave the MX records for Cloudflare Email Routing in place. If the owner does not approve the DNS change, leave the records and the active provider in place.
4. Recreate the service with `docker compose up -d`. Send a test message and verify delivery and the recipient's SPF and DKIM results.

## Static website form

Replace `contact.example.com` with the HTTPS hostname of the reverse proxy. The example works without JavaScript when Turnstile is disabled.

```html
<form action="https://contact.example.com/contact" method="post" accept-charset="UTF-8">
  <label>Nom <input name="nom" autocomplete="name" maxlength="200" required></label>
  <label>Adresse e-mail <input type="email" name="email" autocomplete="email" required></label>
  <label>Téléphone <input type="tel" name="telephone" autocomplete="tel" maxlength="50"></label>
  <label>Sujet <input name="sujet" maxlength="200" required></label>
  <label>Message <textarea name="message" maxlength="5000" required></textarea></label>
  <div hidden>
    <label>Laissez ce champ vide <input name="site_web" autocomplete="off"></label>
  </div>
  <button type="submit">Envoyer</button>
</form>
```

If you enable Turnstile, allow the form page hostname in the widget settings. Load the Turnstile script and place the widget with its public site key inside the form. The widget adds `cf-turnstile-response` and requires JavaScript. Keep the secret on the service.

## Privacy and retention

The service does not store submissions. It holds the submitted fields in memory while it handles the request. It sends the fields to the configured SMTP relay for delivery to the configured recipient. The relay and the recipient's mailbox can retain the email under their own retention rules.

Submission logs contain a UTC timestamp and an outcome. Diagnostics can include a listen failure reason, the function and line of an HTTP panic, the SMTP stage and numeric reply code, or known Turnstile error codes. The logs omit IP addresses, names, email addresses, tokens and message contents.

The service keeps IPv4 addresses, IPv6 /64 prefixes and request counts in memory for rate limiting. It removes expired entries during subsequent traffic. At 10000 entries the service removes the entry with the earliest expiry to admit a new client. The global send limits count each attempt after validation and Turnstile verification, including failed relay attempts. All limits apply per service instance and reset when it restarts.

If Turnstile is enabled, the visitor's browser runs the Cloudflare widget and the service sends its token to Cloudflare for verification. The verification request contains no submitted contact fields or visitor IP address. Describe the enabled services and their retention in the website privacy notice. Configure the reverse proxy to avoid logging form bodies and to follow the same IP address logging policy.

## Checks

Run `go vet ./...`, `go test -race ./...`, `govulncheck ./...` and `docker build --tag formulaire .`. The end-to-end test submits the form over HTTP and uses a local test SMTP relay. GitHub Actions runs the checks and builds the image without publishing it.
