# dcv-start-page

A small web page that lets the users of an idle-stopped Amazon DCV desktop on EC2 see
whether the desktop is off, starting or ready, start it with one click, and connect when a
connection will work. Every start is recorded with the name of the person who started it.

## The problem

A remote desktop runs on one EC2 instance and is served by Amazon DCV. To save money,
something else stops the instance when nobody has used it for a while. Then the next person
who wants the desktop gets the DCV client's ordinary disconnect message, and nothing tells
them the machine is switched off. They have no AWS console and no CLI, so one operator
becomes the only person who can start it.

This service removes that bottleneck:

- The page shows **Stopped**, **Start failed**, **Starting**, **Shutting down**,
  **Running** (preparing or ready) or **Unknown**.
- One button starts the desktop. A second click, or a second user who arrives during boot,
  does nothing harmful: the page shows who started it and how long ago.
- The page offers a connection only when one will work: EC2 state is running, both EC2
  status checks pass, DNS is in sync (when DNS publishing is on) and DCV answers a TLS
  handshake. "Running" alone is not enough, because the OS and DCV need minutes more.
- When the tag matches several desktops, the page shows one row per desktop, each with
  its own state, Start button and connect links.
- The service can start only the tagged desktops, and the IAM policy enforces this
  independently. A start request names its desktop; an id outside the tagged set is refused.
- It fails closed: when it cannot identify the caller, finds no tagged instance, or cannot
  read health, it starts nothing and offers no connection.

It does **not** stop, reboot, resize or terminate instances, proxy DCV traffic, issue
certificates, or install the idle-stop mechanism.

## Identity modes

Exactly one mode is active.

### Tailnet mode (default)

Use it when users reach the desktop over a Tailscale or Headscale tailnet. The page
listens only on the host's own mesh address, the tailnet's ACLs decide who can reach it,
and each caller is identified by `tailscale whois` on the TCP peer address. Starts are
attributed to the signed-in mesh user and device, even when everyone signs in to the
desktop itself as one shared account.

- The listener refuses wildcard addresses (`0.0.0.0`, `::`). With no `--bind`, it uses
  the host's mesh IPv4 and refuses to start if that address is outside `100.64.0.0/10`.
- A caller that the mesh client cannot identify (timeout, error, no user, a tagged device)
  can view the status but cannot start the desktop.
- Plain HTTP is allowed only with `--allow-plain-http`.

### Password mode

Use it when there is no mesh VPN and the page is on public HTTPS.

- The password is a SecureString in SSM Parameter Store, read with the service's own
  credentials at start and again every `--secret-refresh-seconds`. It is never in the
  environment, a flag, a config file or the log. If it cannot be read at start, the
  service refuses to start; a failed refresh keeps the last good value.
- Comparison is constant-time over fixed-length SHA-256 digests.
- A successful sign-in sets `__Host-dcvsp`, a cookie with issue time, expiry and a random
  session id, signed with HMAC-SHA256. Flags: `Secure; HttpOnly; SameSite=Strict; Path=/`.
  The signature is bound to a digest of the current password, so a password change ends
  every session. The signing key is 32 random bytes made at start, or read from a second
  SecureString (`--signing-key-param`) so that sessions survive a restart.
- Failed sign-ins are limited per source address (default 5 in 15 minutes) and in total
  (default 50 in 15 minutes); the service then answers 429 with `Retry-After`.
- Start, sign-in and sign-out POSTs need an `Origin` (or `Referer`) that matches
  `--public-origin`.
- A start is recorded as `password session <short id>` with the source address, plus an
  optional, unverified display name entered at sign-in.
- TLS is mandatory.

## HTTP surface

| Route | Purpose |
|---|---|
| `GET /` | Status page. 500 with the "unknown" page when EC2 cannot be read |
| `GET /api/status` | `{"signature", "desktops": [...]}` for polling, plus `state`, `reason`, `ready`, `message` at the top level when there is one desktop or `?instance_id=` names one; errors give `state: "unknown"` |
| `POST /api/start` | Start the desktop named by the form field `instance_id` (optional with one desktop); 303 to `/`, 400 malformed id, 403 unidentified or not a tagged desktop, 500 when EC2 refuses |
| `GET /connection-file` | `.dcv` file when ready (`application/x-dcv`); `?instance_id=` is required with several desktops; 503 plain text when not ready |
| `GET`/`POST /login`, `POST /logout` | Password mode only |

Every response carries `Cache-Control: no-store`. While the desktop is starting, stopping
or preparing, the page polls `/api/status` every 4.5 seconds and reloads with a plain GET
when the state changes. The page works without JavaScript, apart from the auto-refresh and
the viewer-to-browser hand-off.

## Installation

Python 3.11 or later; the only dependency is boto3. On a machine with access to a package
index:

```sh
pip install .
dcv-start-page --help
```

### Offline: the host never reaches a package index

The [Ansible role](#ansible-role) installs this way, for hosts in a network with no route to
PyPI or any other index. A machine that has access builds a wheelhouse: this package's
wheel plus every runtime dependency (boto3 and its tree), wheels only, for the host's
platform and Python. The host installs from that directory and nothing else:

```sh
pip install --no-index --find-links <wheelhouse> dcv-start-page==1.0.0
```

A missing wheel fails the install; pip does not fall back to an index.

To build the wheelhouse by hand (for example on a connected machine, to carry it to a
control node that has no access either), run from this repository, once per architecture
(`x86_64` or `aarch64`):

```sh
arch=x86_64
SOURCE_DATE_EPOCH=315532800 uv build --wheel --out-dir dist/wheelhouse/$arch .
uvx pip download --only-binary=:all: \
  --platform manylinux2014_$arch --python-version 3.11 --implementation cp --abi cp311 \
  --dest dist/wheelhouse/$arch dist/wheelhouse/$arch/dcv_start_page-1.0.0-py3-none-any.whl
```

`SOURCE_DATE_EPOCH` fixes the timestamps in the wheel, so an unchanged source gives a
byte-identical wheel and a rerun of the role changes nothing on the host.

## Configuration reference

Every option is a flag and an environment variable; flags win. `dcv-start-page -h`
(also `-help` and `--help`) prints this list with defaults. `--check-config` validates and
exits without binding.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--tag-key`, `--tag-value` | `DCVSP_TAG_KEY`, `DCVSP_TAG_VALUE` | not set | EC2 tag that identifies the desktop (preferred) |
| `--instance-id` | `DCVSP_INSTANCE_ID` | not set | Fixed instance id, used only without a tag |
| `--resolve-cache-seconds` | `DCVSP_RESOLVE_CACHE_SECONDS` | 60 | Resolve cache |
| `--region` | `DCVSP_REGION` | `AWS_REGION` | AWS region |
| `--dcv-host` | `DCVSP_DCV_HOST` | required | DCV host name users connect to, used when the tag matches one desktop with no host tag |
| `--dcv-host-tag` | `DCVSP_DCV_HOST_TAG` | DcvHost | Instance tag that holds each desktop's own DCV host name |
| `--dcv-port` | `DCVSP_DCV_PORT` | 443 | DCV port |
| `--dcv-session` | `DCVSP_DCV_SESSION` | console | DCV session id |
| `--dcv-web-path` | `DCVSP_DCV_WEB_PATH` | / | DCV web URL path |
| `--[no-]dcv-check` | `DCVSP_DCV_CHECK` | on | TLS reachability check of DCV |
| `--dcv-check-timeout` | `DCVSP_DCV_CHECK_TIMEOUT` | 3 | Seconds |
| `--bind` | `DCVSP_BIND` | mesh IPv4 / 0.0.0.0 | Listen address |
| `--port` | `DCVSP_PORT` | 443 | Listen port |
| `--tls-cert`, `--tls-key` | `DCVSP_TLS_CERT`, `DCVSP_TLS_KEY` | not set | PEM files; TLS 1.2 minimum |
| `--allow-plain-http` | `DCVSP_ALLOW_PLAIN_HTTP` | off | Tailnet mode only |
| `--mode` | `DCVSP_MODE` | tailnet | `tailnet` or `password` |
| `--tailscale-bin` | `DCVSP_TAILSCALE_BIN` | tailscale | Mesh client binary |
| `--password-param` | `DCVSP_PASSWORD_PARAM` | not set | SSM SecureString with the password |
| `--signing-key-param` | `DCVSP_SIGNING_KEY_PARAM` | not set | Optional SSM SecureString signing key |
| `--secret-refresh-seconds` | `DCVSP_SECRET_REFRESH_SECONDS` | 300 | SSM re-read interval |
| `--session-hours` | `DCVSP_SESSION_HOURS` | 12 | Session lifetime |
| `--rate-limit-failures` | `DCVSP_RATE_LIMIT_FAILURES` | 5 | Failures per address per window |
| `--rate-limit-window` | `DCVSP_RATE_LIMIT_WINDOW` | 900 | Window in seconds |
| `--rate-limit-global` | `DCVSP_RATE_LIMIT_GLOBAL` | 50 | Failures from all addresses per window |
| `--public-origin` | `DCVSP_PUBLIC_ORIGIN` | not set | e.g. `https://start.example.com`; required in password mode |
| `--trusted-proxy` | `DCVSP_TRUSTED_PROXY` | not set | Reverse proxy whose `X-Forwarded-For` is trusted |
| `--dns-zone-id` | `DCVSP_DNS_ZONE_ID` | not set | Turns on DNS publishing |
| `--dns-profile` | `DCVSP_DNS_PROFILE` | not set | AWS profile that assumes the publisher role |
| `--dns-node-name` | `DCVSP_DNS_NODE_NAME` | not set | Desktop's mesh node name |
| `--dns-ttl` | `DCVSP_DNS_TTL` | 30 | Record TTL |
| `--dns-settle-seconds` | `DCVSP_DNS_SETTLE_SECONDS` | 300 | Wait after in-sync |
| `--event-log` | `DCVSP_EVENT_LOG` | /var/log/dcv-start-page/events.jsonl | Event log |
| `--title` | `DCVSP_TITLE` | Remote desktop | Page title |
| `--idle-text` | `DCVSP_IDLE_TEXT` | a period | "stops itself after <text> with nobody connected" |

Example, tailnet mode:

```sh
dcv-start-page --mode tailnet --region us-east-1 \
  --tag-key <tag-key> --tag-value <tag-value> \
  --dcv-host desktop.example.com \
  --tls-cert /etc/dcv-start-page/tls/fullchain.pem \
  --tls-key /etc/dcv-start-page/tls/privkey.pem
```

Example, password mode:

```sh
aws ssm put-parameter --type SecureString --name /dcv-start-page/password --value '<password>'
dcv-start-page --mode password --region us-east-1 \
  --tag-key <tag-key> --tag-value <tag-value> \
  --dcv-host desktop.example.com \
  --bind 0.0.0.0 --public-origin https://start.example.com \
  --password-param /dcv-start-page/password \
  --tls-cert /etc/dcv-start-page/tls/fullchain.pem \
  --tls-key /etc/dcv-start-page/tls/privkey.pem
```

## Target instance

Prefer the tag. A desktop is replaced routinely: hibernation, an instance type change and
an image refresh each create a new instance, and a pinned id then refers to nothing. The tag
lookup includes `pending`, `running`, `stopping` and `stopped` instances. No match gives
the "unknown" page and an event with the count. All filters go in one `Filters` list, so
they apply together. The resolved ids are cached for 60 seconds and an `instances_changed`
event records a change in the set.

Several matches give one row per desktop, labelled with its `Name` tag. Each desktop is
reached at the host name in its own `DcvHost` tag (`--dcv-host-tag`); with one desktop and
no such tag, `--dcv-host` is used, so a one-desktop page works as in 1.0. A running desktop
with no host tag on a several-desktop page can be started but offers no connection. The DCV
check probes each desktop's own host. DNS publishing manages only the `--dcv-host` record,
so it applies only to the desktop reached at that name.

Use the same tag in the IAM condition below, so that the button and the permission always
refer to the same machine.

## IAM policy examples

The files are in [`examples/iam/`](examples/iam/). Replace `<region>`, `<account-id>`,
`<tag-key>`, `<tag-value>`, `<key-id>` and `<zone-id>`.

Service credentials (instance profile), every mode:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ec2:StartInstances",
      "Resource": "arn:aws:ec2:<region>:<account-id>:instance/*",
      "Condition": {"StringEquals": {"aws:ResourceTag/<tag-key>": "<tag-value>"}}
    },
    {
      "Effect": "Allow",
      "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus"],
      "Resource": "*"
    }
  ]
}
```

The describe actions need `"Resource": "*"` because EC2 does not support resource-level
scoping for them. The service gets no stop, terminate, modify or other mutating EC2
permission. If the desktop's volumes are encrypted with a customer managed KMS key, the
key policy must also let this role start an instance that uses it (`kms:CreateGrant` with
`kms:GrantIsForAWSResource`).

- Password mode adds [`password-mode-policy.json`](examples/iam/password-mode-policy.json):
  `ssm:GetParameter` on the password (and signing-key) parameter, and `kms:Decrypt` on the
  parameter key, limited by `kms:ViaService` to `ssm.<region>.amazonaws.com`.
- DNS publishing adds [`dns-assume-policy.json`](examples/iam/dns-assume-policy.json):
  `sts:AssumeRole` on one publisher role. That role
  ([trust](examples/iam/dns-publisher-role-trust.json),
  [policy](examples/iam/dns-publisher-role-policy.json)) allows only
  `route53:ChangeResourceRecordSets` on one hosted zone, limited to the one record name,
  type `A` and action `UPSERT`, plus `route53:GetChange`. It cannot list or read the zone,
  and it can live in another account.

## Optional: publish the desktop's mesh address in DNS

When DCV is reached through the desktop's mesh address, that address changes on every
rebuild. With `--dns-zone-id`, `--dns-profile` and `--dns-node-name`, the service finds the
desktop among the mesh peers (exactly one online peer whose first DNS label or host name
matches, with exactly one IPv4 in `100.64.0.0/10`), UPSERTs the A record named by
`--dcv-host`, waits for the change to be `INSYNC`, then waits `--dns-settle-seconds` for
resolvers to drop the old answer. Only then is DNS ready. State is held in memory, so a
restart publishes once more. Repeated errors are logged at most once a minute.

## Event log

One JSON object per line, with `ts` (UTC, ISO 8601) and `event`: `listening`, `started`,
`no_action`, `refused`, `start_failed`, `state_read_failed`, `status_checks_unreadable`,
`instance_changed`, `dns_publish`, `dns_in_sync`, `dns_ready`, `dns_not_ready`,
`signin_succeeded`, `signin_failed`, `rate_limited`, `secret_refresh_failed` and
`internal_error`. A write failure never breaks a request. Passwords, digests, cookie
values and the signing key are never written. The page's "started by" line is read back
from the last 20 KB of this file, so it survives a restart.

## Ansible role

The role is in [`ansible/roles/dcv_start_page`](ansible/roles/dcv_start_page); see
[`ansible/playbook.example.yml`](ansible/playbook.example.yml).

```yaml
- hosts: start_page
  become: true
  roles:
    - role: dcv_start_page
      vars:
        dcv_start_page_region: us-east-1
        dcv_start_page_tag_key: <tag-key>
        dcv_start_page_tag_value: <tag-value>
        dcv_start_page_dcv_host: desktop.example.com
        dcv_start_page_tls_cert_src: files/start.example.com/fullchain.pem
        dcv_start_page_tls_key_src: files/start.example.com/privkey.pem
```

It:

1. fails on the control node if the certificate or key file is missing;
2. installs without the host ever reaching a package index (see
   [Offline](#offline-the-host-never-reaches-a-package-index)): the control node builds the
   wheelhouse once per run (`delegate_to: localhost`, `run_once`), the role copies the
   directory for the host's architecture to the host, creates the virtual environment with
   the distro Python and runs `pip install --no-index --find-links` against it. No other
   pip or uv command runs on the host;
3. creates a system user with no login shell and no home directory, a root-owned code
   directory and virtual environment, a TLS directory readable only by the service user
   (0750 directory, 0640 files), a 0640 event log owned by the service user, an optional
   AWS config file with the DNS publisher profile, an environment file and a hardened
   systemd unit (`NoNewPrivileges`, `ProtectSystem=strict`, only `CAP_NET_BIND_SERVICE`);
4. enables and starts the unit and restarts it when any input changes;
5. after the handlers run, checks that the page answers 200 over HTTPS at the address it is
   meant to listen on (without name validation, because the request goes to an address)
   and that the state endpoint returns JSON, then prints the state and readiness. A unit
   that is "active" is not proof that the service listens where it should.

The role downloads and installs no OS packages. The host needs, beforehand:

| Distribution | Packages | `dcv_start_page_python` |
|---|---|---|
| Debian 12 | `python3`, `python3-venv` | `/usr/bin/python3` (3.11, the default) |
| Ubuntu 24.04 | `python3`, `python3-venv` | `/usr/bin/python3` (3.12) |
| Ubuntu 22.04 | `python3.11`, `python3.11-venv` | `/usr/bin/python3.11` (the default `python3` is 3.10) |
| EL 9 | `python3.11` | `/usr/bin/python3.11` (the default `python3` is 3.9) |

The role checks that this interpreter is at least `dcv_start_page_wheel_python_version` and
has the `venv` and `ensurepip` modules before it creates anything.

Wheelhouse variables:

| Variable | Default | Meaning |
|---|---|---|
| `dcv_start_page_wheelhouse_build` | `true` | Build the wheelhouse on the control node (needs uv and index access there). `false`: use an existing one |
| `dcv_start_page_wheelhouse_dir` | `<repository>/dist/wheelhouse` | Wheelhouse on the control node, one subdirectory per architecture |
| `dcv_start_page_wheelhouse_pip` | `[uvx, pip]` | Command that runs pip on the control node |
| `dcv_start_page_wheel_archs` | `[x86_64, aarch64]` | Architectures built |
| `dcv_start_page_wheel_arch` | the host's `ansible_facts['architecture']` | Subdirectory a host installs from |
| `dcv_start_page_wheel_platform` | `manylinux2014` | Platform tag prefix, joined with the architecture |
| `dcv_start_page_wheel_python_version` | `3.11` | Target Python for `pip download`, and the minimum on the host |
| `dcv_start_page_wheel_implementation` | `cp` | Target implementation |
| `dcv_start_page_wheel_abi` | `cp311` (from the Python version) | Target ABI |
| `dcv_start_page_version` | `1.0.0` | Version installed; equal to `pyproject.toml` |

Role variables mirror the configuration reference with a `dcv_start_page_` prefix; see
[`defaults/main.yml`](ansible/roles/dcv_start_page/defaults/main.yml). None of the
defaults is specific to a site.

## Certificates

The service reads a PEM certificate chain and key; it does not issue them. DNS-01
validation (for example with an ACME client and a Route 53 DNS plugin) needs no inbound
connection, so a host with no ingress, whose public name resolves to a private or mesh
address, can still get a publicly trusted certificate. Any other source of a certificate
for the page's name works too. In tailnet mode on a trusted mesh you can also run plain
HTTP with `--allow-plain-http`.

## Design notes

### Why not a function behind a load balancer

Tailnet mode identifies the caller from the TCP peer address. A mesh subnet router
rewrites the source address of the traffic it forwards, so a function or service behind a
load balancer that is reached through the router sees the router's address, not the
user's. Every caller would look like the same machine and no start could be attributed.
The service therefore runs on a host in the mesh and listens on that host's own mesh
address.

### Why not an edge function

An edge function is a public endpoint: it would need its own sign-in in front of a button
that spends money, and it cannot see the tailnet identity at all. It also has no AWS API
access of its own, so it would need long-lived AWS credentials stored at the edge to call
`StartInstances`. A small service with an instance profile keeps the credentials in AWS
and the endpoint private.

## Development

```sh
uv run pytest          # offline; EC2, SSM, Route 53 and the mesh client are fakes
uvx ruff check .
```

## License

MIT. See [LICENSE](LICENSE).
