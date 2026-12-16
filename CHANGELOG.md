# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-16

### Added

- SAML identity mode (`--mode saml`): users sign in through a SAML 2.0 identity provider,
  written for AWS IAM Identity Center as a customer managed SAML 2.0 application.
  SP-initiated sign-in with the HTTP-Redirect binding; the response arrives with the
  HTTP-POST binding at `POST /saml/acs`. The page checks the signature against the
  certificate in the identity provider metadata, the audience, the destination and
  recipient, the time limits with 60 seconds of skew, `InResponseTo` against a request
  this browser started, and assertion replay. A good response sets the signed
  `__Host-dcvsp` session cookie with the user's NameID and display name.
- The pending sign-in is kept in the browser, in an HMAC-signed `__Host-dcvsp-saml` cookie
  (request id and issue time, 10 minutes), not on the server.
- SAML responses must hold exactly one assertion, as a direct child of the Response, and
  every signature must use SHA-256 or stronger; SHA-1 is refused.
- The `saml2` library logger is silenced; refused sign-ins log only an error type name.
- `GET /saml/metadata`: the page's SP metadata, for upload to the identity provider.
- Options `--saml-idp-metadata-url`, `--saml-idp-metadata-file`, `--saml-allowed-users` and
  `--saml-xmlsec-binary`. `--public-origin`, `--session-hours`, `--signing-key-param`,
  `--secret-refresh-seconds` and `--trusted-proxy` also apply in SAML mode.
- A start in SAML mode is recorded as `saml user <NameID>`.
- Ansible role: `saml` mode, with `dcv_start_page_saml_idp_metadata_url`,
  `dcv_start_page_saml_idp_metadata_src`, `dcv_start_page_saml_allowed_users` and
  `dcv_start_page_saml_xmlsec_binary`. In SAML mode it installs the `xmlsec1` OS packages
  (`xmlsec1`; on EL also `xmlsec1-openssl`) unless
  `dcv_start_page_saml_install_xmlsec1` is false. In SAML mode the verify step checks
  `/saml/metadata`.

### Changed

- New runtime dependency: pysaml2 (pure-Python wheels). SAML mode also needs the `xmlsec1`
  OS package on the host; the other modes do not.
- The listener accepts a request body of up to 256 KiB on `POST /saml/acs` in SAML mode.
  Every other route keeps the 8 KiB limit.

## [1.1.1] - unreleased

### Fixed

- The Ansible role's verify step failed every tailnet-mode install of 1.1.0: "Report the
  state" read `state`, `ready` and `message` from the top of `/api/status`, which 1.1.0
  moved into the `desktops` list. It now prints one line per desktop.

## [1.1.0] - 2026-12-15

### Added

- Several desktops behind one tag: the page shows one row per desktop, labelled with its
  `Name` tag, each with its own state, Start button and connect links.
- `--dcv-host-tag` (default `DcvHost`): the instance tag that holds each desktop's own DCV
  host name. The DCV check probes that host.
- `instance_id` on `POST /api/start`, `GET /api/status` and `GET /connection-file`. A start
  for an id outside the tagged set is refused and logged as `refused` / `not_a_target`.
- `GET /api/status` returns `signature` and a `desktops` list; the page polls on the
  signature.

### Changed

- The tag lookup no longer requires exactly one match. Several matches are listed; only no
  match gives the "unknown" page, which now says that no desktop matches the setting.
- The event for a change in the resolved instances is `instances_changed`, with `old_ids`
  and `new_ids`; 1.0 wrote `instance_changed` with `old_id` and `new_id`.
- One desktop with no host tag renders as in 1.0, using `--dcv-host`.

## [1.0.0] - 2026-12-07

### Added

- Status page for one EC2-hosted Amazon DCV desktop: stopped, start failed, starting,
  shutting down, running (preparing), running (ready) and unknown.
- One-click start, accepted only from an identified caller. A second click or a second
  user during boot does nothing and is logged as "no action".
- Target resolution by EC2 tag (preferred) or fixed instance id, with an exactly-one-match
  rule, a short resolve cache and an event when the resolved instance changes.
- Readiness gate: both EC2 status checks, optional DNS publishing in sync and settled, and a
  TLS reachability check of the DCV endpoint. Anything unclear is "not ready".
- Three ways to connect when ready: the `dcv://` viewer link with an explicit port and a
  browser fallback, a downloadable `.dcv` connection file, and the browser client link.
- Tailnet sign-in mode: callers are identified by the mesh client's peer lookup; the
  listener refuses wildcard addresses.
- Password sign-in mode: password in an SSM SecureString, refreshed on an interval;
  constant-time comparison; HMAC-SHA256 signed session cookies bound to the current
  password; per-address and global rate limits; Origin/Referer checks; TLS required.
- Optional DNS publishing of the desktop's mesh address through a dedicated,
  UPSERT-only Route 53 role.
- JSON-lines event log, including a durable last-start record read back from the log tail.
- `-h`, `-help` and `--help`, `--version` and `--check-config`.
- Ansible role with a hardened systemd unit and post-install verification. The host never
  reaches a package index: the control node builds a wheelhouse (this package and its
  runtime dependencies, wheels only, for `manylinux2014` `x86_64` and `aarch64`), and the
  host installs from it into a root-owned virtual environment, made with the distro Python,
  with `pip install --no-index`. A test checks that every pip invocation on the host is
  offline and that the wheelhouse is built only on the control node.
- Least-privilege IAM policy examples.
