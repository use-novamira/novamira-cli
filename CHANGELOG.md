# Changelog

## Unreleased

### Fixed

- When the CLI is not allowed to open one of its own files, the error now
  names the file and says what to check, where it said only "An unexpected
  internal error occurred".
- `--verbose` now shows the kind of error and the system error behind it,
  which it printed as `[REDACTED]`.

## 1.5.0

### Changed

- The CLI now requires Node.js 22.12 or newer.
- On Windows the CLI starts PowerShell, the browser launcher and the package
  manager by their full path.
- Commands are faster on Windows: each one starts PowerShell fewer times, and
  each start does less work.
- The installers put the Novamira skill in the folders where Antigravity,
  Antigravity CLI, fx, Goose and Zencoder now look for their skills.

### Fixed

- `novamira update` works again on Windows, where it ended with "An unexpected
  internal error occurred".
- A token refresh that gets no usable answer from the site, such as a network
  error, a timeout or a firewall page, no longer removes the stored login. The
  next command refreshes again, where you previously had to run
  `novamira auth login` after a single failed attempt.

## 1.4.0

### Tweak

- The core guide explains AI approvals on Novamira v2 sites: the review that
  goes inside the input of a call that changes the site, the code of the
  site's approval rules, the code that groups the calls of one request in the
  AI change history, what to do while a call waits for a person, and to
  describe calls to people in plain words.

### Fixed

- `upload` shows the site's message, with the link where a person decides,
  when creating the upload link waits for an approval on Novamira v2, instead
  of "Temporary upload endpoint is missing or invalid".
- `run` no longer reports a local input schema mismatch for the Novamira v2
  review sent inside the input.
- `doctor` no longer fails the site skills check on sites in read mode, which
  hide the Abilities that write, edit and delete skills. In read mode only
  reading skills is required.
- The macOS and Linux installer and `novamira update` explain how to fix an
  npm global folder that the current user cannot write to, instead of ending
  with npm's permission error and its suggestion to retry as root.

## 1.3.6

### Tweak

- `auth login` supports Novamira 1.12.10 and newer, which name the
  full-access OAuth scope `full_access` instead of `mcp`. Existing logins keep
  refreshing on those sites, and `doctor` no longer reports the scope as
  unavailable.

## 1.3.5

### Fixed

- Login and site commands now avoid failures caused by WordPress displaying
  error notices in their responses.

## 1.3.4

### Fixed

- Windows profiles using file-based credentials can now log in again after
  their stored credential is removed, including after a failed token refresh.
  Missing credentials no longer cause an internal error.

## 1.3.3

### Changed

- The installers can now set up the Novamira skill for Grok Build, MiniMax
  Code, Posit Assistant, Kimchi, fx, and Sarvam Code. They now require Node.js
  22.20 or newer.

### Fixed

- `auth login` now prints the authorization URL and a waiting notice even when
  it opens the browser, so the URL can be opened in the browser where you are
  signed in to WordPress when the system browser is a different one. A login
  that times out now explains how to retry.
- Bundled agent guidance now tells agents to read login output while it waits
  and relay the authorization URL, instead of blocking silently.

## 1.3.2

### Fixed

- HTTP connections to local development sites using `*.localhost` domains were
  incorrectly rejected.
- Site profile names now accept accented letters for login, selection, and
  management.
- Windows: `auth login` now opens the system browser when started from a bundled
  desktop app, instead of leaving the authorization waiting without a browser.
- Sites running WordPress development builds such as `7.2-alpha-63789` can now
  connect when their numeric version meets the required minimum.

## 1.3.1

- Add managed command-prefix rendering for bundled core guidance, full references
  and JSON output. Embedded distributions can use `novamira-hq site-cli` while
  preserving site-owned guidance and Ability identifiers.
- Replace standalone update guidance with the distributor's update hint in
  managed mode.

## 1.3.0

### Added

- Public `@novamira/cli/entry` callable entry point with a managed-distribution
  option that suppresses update checks and delegates updates to the distributor.
- Offline compiled Deno acceptance for the entry point and bundled guide data.
- Deno diagnostics report the actual runtime instead of its Node compatibility
  version.

### Fixed

- `auth login` recovers a site whose OAuth client registration is gone, which
  happens when the plugin is reinstalled, the site is restored from a backup,
  or the registration is old enough to have been pruned. The login now confirms
  the site still holds the stored client before opening the browser, and
  registers a new one when it does not, instead of sending the browser to a
  page that answers `Unknown client_id.` while the CLI waits out its timeout.
- Windows: Credential Manager operations now preserve PowerShell's
  `if`/`elseif`/`else` chain, fixing OAuth login failures after approval and
  failed credential reads and deletes. Windows CI now exercises a real
  credential write, read, replacement, and delete round trip.

## 1.2.0

### Added

- `sites rename <name> <new-name>` renames a site profile, moving its stored
  OAuth credentials with it and invalidating the old profile's cached Ability
  metadata. It never changes the site URL, origin, or grant, and it does not
  revoke remote access.
- The installers run unattended: set `NOVAMIRA_AGENT` to choose the agent that
  receives the Novamira skill, or `NOVAMIRA_SKIP_SKILL=1` to install only the
  CLI.

### Fixed

- Linux: Secret Service credential storage is now detected when the installed
  `secret-tool` does not support the non-portable `--version` option.
- Windows: OAuth credentials with realistic access and refresh token lengths
  now fit within Credential Manager's credential-blob limit.

## 1.1.0

### Added

- `auth login --device` authorizes with a device code instead of a local
  browser, for SSH sessions, containers, and any host whose browser cannot reach
  a loopback listener on the CLI. The CLI prints a verification URL on the site
  and a short user code, then polls until the code is approved; it opens no port
  and launches no browser. Sites that do not advertise the grant report
  `server_unsupported`, and the browser flow still works there.

## 1.0.3

### Changed

- The core guide now keeps agents proactive: setup, discovery, and description
  run without narration, and the user is involved only for mutation approval,
  browser sign-in, a genuine ambiguity, or a failure they must act on.

### Fixed

- Ability failures now show the actionable error message returned by WordPress
  instead of replacing it with a generic REST or schema-validation message.
- File-editing refusals such as identical strings, missing matches, and multiple
  matches now report a non-retryable validation error instead of an internal
  error.
- `discover` no longer stalls on sites with many Abilities; the whole discovery
  is cached in one batch.
- Windows: `doctor` inspects and repairs permissions in one helper process
  instead of one per target.
- Windows: hardening no longer fails when `Set-Acl` reports a missing
  `SeSecurityPrivilege` but the permissions are already correct.
- Windows: interrupted commands no longer leave `powershell.exe` running.
- Windows: paths that are not plain ASCII, such as `C:\Users\José`, are hardened
  and verified correctly.
- The Ability cache stays within its size budget during a large discovery and
  reclaims abandoned temporary files.
- `doctor` no longer fails when another `novamira` process removes a lock file
  mid-check.
- A discovery that fails part way keeps the records it already refreshed.

## 1.0.2

### Changed

- Login now always grants full access, without access modes.
- The minimum compatible Novamira server version is now 1.11.1.

## 1.0.1

### Fixed

- Windows: `auth login` failed with an internal error after a successful
  browser sign-in and stored no profile. ([#1])
- Windows: `doctor` always reported `storage.permissions` as failing, and
  `doctor --fix` could not repair it.
- Windows: credential storage and browser launch failed when the CLI was run
  from a PowerShell 7 session.
- `NOVAMIRA_ALLOW_INSECURE_HTTP` is now honored on every request path.
- Reentrant profile locks fail immediately instead of stalling for the
  ten-second lock timeout.

## 1.0.0

First stable release.

[#1]: https://github.com/use-novamira/novamira-cli/issues/1
