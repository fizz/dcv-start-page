# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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
