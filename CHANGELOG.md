# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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
