# Wazuh webhook setup

The recommended data path is a custom Wazuh Manager integration that makes a
single authenticated HTTPS request to the hosted FastAPI endpoint at
`/api/v1/ingest/wazuh`. Accepted alerts appear in the dashboard's list and can
be triaged; responses include normalized fields only, not the original raw
payload. A separate local receiver remains available for lab use.
The optional Indexer provider
is still available for direct read-only queries, but the webhook does not
require exposing the Indexer, Dashboard, or Manager API.
Authentication signs the timestamp, one-use nonce and exact request body
with HMAC-SHA256. If a Wazuh payload has no event timestamp, the receiver uses
its normalization time and persisted data identifies it as a receiver
timestamp; the original payload remains available for audit.

## 1. Configure the hosted backend

Set `WAZUH_WEBHOOK_SECRET` on the backend hosting service to a random value of
at least 32 bytes (generate one with `openssl rand -hex 32`). Set the identical
value as `SOC_TRIAGE_WEBHOOK_SECRET` in the Wazuh Manager's protected
environment. Ensure the hosting service uses HTTPS and has persistent database
storage if ingested records must survive restarts. The receiver enforces
`WEBHOOK_MAX_BODY_BYTES` and `WEBHOOK_MAX_CLOCK_SKEW_SECONDS`.

On the Manager, set `SOC_TRIAGE_WEBHOOK_URL` to
`https://<dominio-do-backend>/api/v1/ingest/wazuh`, or use that URL in `hook_url`
in the Wazuh integration configuration below.

## 2. Optional local receiver

For development on a single host, the existing standalone receiver can still
be run instead of the hosted API:

On the host that will run the bot:

```bash
cd /path/to/soc_ai_triage
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-api.txt
cp .env.example .env
```

Set a random secret of at least 32 bytes in `.env` and retain the same value
for the Wazuh Manager's protected environment:

```bash
openssl rand -hex 32
```

For a Manager on the **same Ubuntu host**, leave
`WEBHOOK_BIND_HOST=127.0.0.1` and use
`http://127.0.0.1:8765/webhook/wazuh` on the Manager. Loopback HTTP is
acceptable only in this same-host case: the HMAC still authenticates every
request, and traffic does not leave the host.

If the Manager and bot run on different machines, do not assume an address
or route. Determine a private address reachable from the Manager, bind the
receiver to that private interface, configure a valid TLS certificate and
key (`WEBHOOK_TLS_CERT`, `WEBHOOK_TLS_KEY`), and set the URL to that
certificate's private DNS name. Allow inbound traffic only from the Manager
on the receiver port in the host/network firewall. Keep the receiver off
public interfaces. The sender verifies certificates by default; for a
private CA, set `SOC_TRIAGE_WEBHOOK_CA_BUNDLE` on the Manager.

Start the service in a terminal:

```bash
. .venv/bin/activate
python scripts/run_wazuh_webhook.py
```

The service creates missing database tables and applies only additive
columns to an existing `alerts` table. Stop this foreground process with
Ctrl-C. This standalone receiver is for local ingestion only. The hosted
FastAPI endpoint stores accepted events and the dashboard shows normalized
fields from the latest 100 records.

For a persistent deployment, run the receiver under a dedicated unprivileged
service account and a system service manager. Protect its environment file
with owner-only permissions; choose a database path writable only by that
account. Do not run the receiver as root.

## 3. Configure the Wazuh Manager

Install the integration script as a custom integration. On the Manager,
using the Wazuh installation's documented ownership and permissions:

```bash
sudo install -o root -g wazuh -m 0750 \
  /path/to/soc_ai_triage/scripts/wazuh_custom_integration.py \
  /var/ossec/integrations/custom-soc-triage
```

Provision the same HMAC secret as `SOC_TRIAGE_WEBHOOK_SECRET` in a
root-readable-only environment file, for example
`/etc/wazuh-manager/soc-triage.env` (`chmod 600`). Configure the Wazuh
Manager service to load that file using a systemd drop-in:

```ini
[Service]
EnvironmentFile=/etc/wazuh-manager/soc-triage.env
```

The file should contain:

```ini
SOC_TRIAGE_WEBHOOK_SECRET=<same-random-secret-as-receiver>
```

Optionally set `SOC_TRIAGE_WEBHOOK_CA_BUNDLE` there for a private CA. The
endpoint itself is supplied to the standard Wazuh custom integration through
`hook_url` (the script also supports the `SOC_TRIAGE_WEBHOOK_URL` environment
override).

For the optional Indexer reader, set `WAZUH_CA_BUNDLE` to the trusted CA
file when the server uses a private CA; leave `WAZUH_VERIFY_SSL=true`. Avoid
disabling certificate verification.

Add an integration entry to `/var/ossec/etc/ossec.conf`, preserving all
existing configuration. Replace the URL only after confirming the network
path described above:

```xml
<integration>
  <name>custom-soc-triage</name>
  <hook_url>https://dominio-do-backend/api/v1/ingest/wazuh</hook_url>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

For local receiver testing, use `http://127.0.0.1:8765/webhook/wazuh` on the
same host. Adjust the rule-level filter to the lab's alert volume.
Validate the configuration and restart the Manager using the supported
procedure for the installed Wazuh version. The integration forwards alert
JSON only; it does not call the Manager API, run endpoint commands, or
change Windows agent settings.

For the standard Ubuntu systemd unit, apply and verify the change with:

```bash
sudo systemctl daemon-reload
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
sudo journalctl -u wazuh-manager -n 100 --no-pager
```

## 3. Test the path

With the receiver running and both environments provisioned, send a clearly
simulated event from the Manager environment:

```bash
set -a
. /etc/wazuh-manager/soc-triage.env
set +a
export SOC_TRIAGE_WEBHOOK_URL=http://127.0.0.1:8765/webhook/wazuh
python3 /path/to/soc_ai_triage/scripts/wazuh_custom_integration.py --sample
```

The sender retries network/5xx/429 failures at most twice after the initial
attempt, with a request timeout. It never logs the secret or alert contents.
The response must be accepted (`0` exit status); the receiver logs ingestion
or rejection without logging credentials or the raw payload.

The payload is persisted in `alerts.raw_payload`, and its Wazuh rule level is
stored independently from the deterministic triage risk score. The public
list returns the latest 100 Wazuh alerts with normalized fields, excluding
the raw payload and full log. Re-send the same sample: it should be
acknowledged as a duplicate and not create another alert row.

The dashboard/API currently has no analyst login. Do not send real production
alerts to an internet-facing demo, because normalized fields such as IP
addresses, usernames and hostnames are visible to visitors. Use sanitized lab
events for a public showcase.

For the webhook, check receiver logs, the Manager's integration logs, the
persisted alert and the `WAZUH_WEBHOOK_INGESTED` /
`WAZUH_WEBHOOK_DUPLICATE` audit events. The separate
`scripts/check_wazuh_connection.py` checks only the optional Indexer. Never
test with a real incident payload in shell history or paste secrets into
commands on shared systems.

## 4. Troubleshooting and limits

- **Connection refused / timeout:** check which host runs each service,
  the actual VM network mode, route, bind address, and firewall. Loopback
  works only when Manager and receiver share the same host/network namespace.
- **HTTP 401:** check that the secret matches exactly, both hosts have
  synchronized clocks, and the request uses the expected HMAC headers.
- **HTTP 413:** increase `WEBHOOK_MAX_BODY_BYTES` only if legitimate Wazuh
  alert sizes require it; retain a finite limit.
- **TLS verification failure:** use a certificate matching the receiver's
  DNS name and correct CA bundle; do not disable sender verification.
- **Alert not persisted:** check the Manager integration name, script
  ownership/executable permissions, `<alert_format>json</alert_format>`,
  rule filter, and Manager service environment.
- Webhook ingestion stores and normalizes an alert but does not fetch
  related events. It deliberately does not mix simulated logs with real
  Wazuh alerts. Use the optional Indexer provider for live correlation if a
  secured, read-only route is available.
- User/asset/threat-intelligence enrichment still uses local laboratory
  datasets. No actual network connection to the user's Wazuh server, Windows
  endpoint, firewall, or VM was available for this code change; validate
  those separately before operational use.
