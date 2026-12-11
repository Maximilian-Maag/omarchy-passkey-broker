# Changelog

## Unreleased

### Fixed
- **The daemon token is no longer on `window.__passkeyBridge`, and the rendered bridge is 0600.**
  The userscript runs in the page's own world (`@grant none`), and the object it published carried
  `CONFIG` — port *and* token — so any site could read the token and then list or delete the user's
  passkeys over the loopback port. `CONFIG` now stays in the closure (exposed only under CommonJS,
  where the tests run and there is no page), and `bridge_build.install` creates the rendered script
  with mode 0600 like every other token-bearing file here, instead of the caller's umask (#26).

### Added
- **A page whose Content-Security-Policy refuses the loopback origin can complete a ceremony.**
  github.com and stripe.com send `connect-src` without the broker's origin, so every XHR from
  those pages fails with `NetworkError` while the daemon is running — measured on github.com.
  Such a page used to get an explainer that refused the ceremony. It now installs and routes each
  request through `/ceremony.html`, a page the daemon serves: the request is made from the
  daemon's own origin and the answer returns over `postMessage`. The window accepts only the two
  ceremony routes, only from the page that opened it, and the broker token travels in the
  `postMessage` rather than a URL, so the daemon still answers `403` to a page that opens it
  without one. The attempt adds a window that opens and closes itself; where a browser blocks it,
  the failure names that instead of hanging.
- **The daemon logs one line per request, so "the button did nothing" can be told apart from "the
  page never asked".** Every route answers with a code but said nothing about it, and the refusal
  case (`403`) and the silent case (no request at all) looked identical in the journal — which is
  exactly the ambiguity a passkey that does not react produces. Each request now writes one line
  to stderr (the journal): method, route, host, status. Nothing else: the query string is dropped
  except `host`, and the token only ever travels in a header, so no secret can reach the log.

- **`tools/run_tests.sh` runs every python stage under an interpreter that has the runtime
  dependencies.** The script hard-coded `python3`, but `cryptography` and `fido2` are installed into
  the plugin venv (`~/.local/share/omarchy-passkey-broker/venv`) — so on the machine the plugin is
  installed on, the regression suites died at import with `No module named 'cryptography'` before a
  test ran, while CI stayed green because its workflow pip-installs both modules (#24). The script
  now resolves `$PYTHON`, then the installed venv, then the PATH's `python3`, and names the choice in
  its output; `tests/shell/test_run_tests_interpreter.sh` fails against the old script with a PATH
  stub that refuses to run.
- **Reinstalling no longer leaves a disabled bridge.** `install.sh` restarts the daemon and then
  renders the userscript with the port it is *listening* on — but a restart returns before the
  process has bound its port, so the render found no daemon and wrote port 0, which the bridge
  reads as "no broker" and switches itself off. Every passkey then did nothing, on a machine whose
  install had just reported success; the give-away was `passkey-bridge-build: bridge disabled (no
  daemon running)` in the installer's own output. The installer now waits for the daemon to
  answer, up to ten seconds, before rendering.
- **The token PIN is entered into a masked field.** The menu's input mode draws what is typed, and
  it is the only prompt a bare session has, so the PIN sat readable on screen for as long as it
  took to type. The prompt now passes `--password`, which the shell gained in
  `omacom/omarchy#22262`; an `omarchy-menu-input` from before that flag skips unknown arguments,
  so this is harmless where the shell has not been updated yet and starts masking as soon as it
  has. The askpass fallback is untouched — it masks its own field.
- **Two ceremonies at once no longer break each other's CTAP channel.** The daemon answers every
  request on its own thread and each one opened the security key independently — but a FIDO2 token
  keeps the channel of its *last* INIT, so the second open invalidated the first ceremony's
  channel. python-fido2 logged `CTAP channel busy, trying again...`, gave up with
  `ConnectionFailure("Wrong channel")`, and the handler answered `500`: a page that retried while
  the first ceremony was still waiting for a touch lost both attempts and showed only its generic
  error, with a healthy key and no credential missing. Device access is now serialised — a second
  ceremony waits for the first and says the key is busy if it waits too long, instead of parking a
  request in a thread for ever. Opening the device retries once after re-listing, for a node that
  renumbered or a channel another process held for a moment; the ceremony itself is never
  repeated, because `make_credential` writes a credential to the token.
- **The daemon keeps its port across restarts, so a live browser keeps working.** The port is baked
  into the browser userscript, and binding a fresh one on every start quietly killed every passkey
  ceremony in a running browser — measured here: two restarts moved it 39039 → 44907 and only
  re-rendering the script *and* restarting the browser brought it back. Precedence is now the
  caller, then `PASSKEY_BROKER_PORT`, then the port used last time; a port that is genuinely taken
  still falls back to a free one rather than keeping the daemon down.
- **A page whose loopback origin a CSP blocks is refused instead of left waiting.** Leaving such a
  page native was the rule since 1.2.12, on the theory that the engine could still drive a security
  key. It cannot: qutebrowser 3.7 has no WebAuthn of its own, so a native ceremony never settles at
  all — measured on a loopback probe page, `create()` was still pending 168 s later, past its own
  120 s timeout. The page now gets an immediate `NotAllowedError` naming the cause. The trade-off
  is the old one in reverse: a fast, explicit failure against a silence that looks like a broken
  key.
- **A token's PIN is asked for through a prompt that exists on this desktop.** `systemd-ask-password`
  is a socket with no agent behind it in a bare Omarchy session, so the call sat for its whole 120 s
  timeout and answered nothing — and every ceremony that needed the PIN died as a bare *"An error
  occurred"* at the relying party, with nothing on screen to say why. The prompt is now the menu's
  input mode (`omarchy-menu-input`) whenever the shell answers, and askpass only where the menu is
  absent; a cancel is a cancel and is not re-asked through a second helper. Verified against the
  real key: `passkey-broker register --backend token` reaches the token instead of failing at the
  prompt.

- **A site whose Content-Security-Policy forbids the loopback origin is left native instead of
  failing with "broker unreachable".** `daemonReachable()` let the baked site lists stand in for
  the page's own probe, on the reasoning that a strict CSP refuses the probe while the daemon is
  up. That is backwards: on such a site `http://127.0.0.1:<port>` is unreachable whether the daemon
  is alive or not, so the bridge patched `navigator.credentials.create` and every registration died
  in the transport — and the engine's own security-key path was lost with it. Adding a security key
  on Stripe (`connect-src` with no loopback) is the case that proved it: three CSP refusals, one
  "broker unreachable". The probe now decides alone, and where it is refused the page keeps its
  native WebAuthn.

## 1.2.12

### Fixed
- **The private venv lived inside the plugin folder, which made the plugin un-updatable.** A venv
  always contains a symlink (`.venv/lib64` → `lib`), and `omarchy-plugin-validate` refuses symlinks
  inside a plugin folder — so `omarchy plugin update` merged the new commit and then **rolled back**
  ("update of 'Maximilian-Maag.passkey-broker' failed validation"), leaving the installation silently
  pinned to the version it already had. It also dirtied the checkout on every install (an untracked
  `.venv`, plus a `chmod` the manager's fast-forward then refused). The venv now lives under the
  plugin's data dir — `${XDG_DATA_HOME:-$HOME/.local/share}/omarchy-passkey-broker/venv`, overridable
  with `PASSKEY_BROKER_VENV` — install.sh removes the legacy copy inside the checkout, and the CLI
  wrappers and the systemd unit point at the new path.

### Tests
- `tests/shell/test_venv_path.sh` pins the venv location: outside the plugin folder, under the data
  dir, `XDG_DATA_HOME` honoured, an explicit override wins, and the legacy path still identified so
  the installer can clean it up.

## 1.2.11

### Fixed
- **A version-manager shim could become the interpreter, leaving the broker with no venv and its
  service down.** `ensure_venv` rebuilt with `readlink -f "$(command -v python3)"`, and on a mise
  machine that shim resolves to the version manager's own binary (`/usr/bin/mise`): the rebuild ran
  `mise -m venv <dir>`, which mise answers with `error: unexpected argument '-m' found`, so the venv
  was never created — `ExecStart` then pointed at a missing interpreter. The new `venv_interpreter`
  resolves in order (explicit `VENV_PYTHON` override → the system interpreter → the path the
  interpreter reports for itself → the bare name), skips anything that *is* a version manager
  (`mise`, `asdf`, `pyenv`, …), and requires each candidate to actually run before choosing it, so a
  shim that answers with garbage cannot be selected. Measured: the same command now rebuilds with
  `/usr/bin/python3` and the daemon comes back up.
- **Installing dirtied the plugin checkout, which then blocked `omarchy plugin update`.** `bin/passkey-bridge-build` was recorded `100644` while `install.sh` chmods it `+x` in the installed
  checkout, so every install left a modified file behind and the next `git merge --ff-only` refused
  with "you have local changes" — the plugin silently stopped receiving updates. The file is now
  recorded executable.

### Tests
- `tests/shell/test_ensure_venv.sh` reproduces the shim trap (a `python3` that is a symlink to the
  manager binary) and asserts that the manager is never used to build a venv while a rebuild still
  produces a healthy one.

## 1.2.10

### Fixed
- **A page's Content-Security-Policy could silently take the bridge out of the ceremony.** The
  per-host decision came from a page request (`GET /has?host=…`), which a strict `connect-src`
  blocks — and a blocked ask was indistinguishable from "nothing stored here", so `get()` fell
  back to an engine that cannot complete a ceremony and the broker-stored credential was never
  offered. `passkey-bridge-build` now bakes `{blocked, has}` into the rendered script (the
  daemon re-renders after a registration, the CLI after `block`/`unblock`/`delete`), so the
  decision needs no page request; the platform-authenticator claim likewise trusts a build that
  carries the lists when the health probe is refused. Builds without the lists keep probing.

## 1.2.9

### Added
- **Interactive PIN prompt for the token backend.** A browser-driven ceremony with no
  `PASSKEY_TOKEN_PIN` in the environment now prompts once through `systemd-ask-password` and
  caches the answer for the daemon's lifetime, instead of failing with "set the env var and
  retry" (the limitation the README used to list). A token without a client PIN is never
  prompted; `PASSKEY_BROKER_NO_PROMPT=1` forbids prompting for headless use; with no helper on
  PATH the call proceeds without a PIN, as before. The PIN is still never read from argv.

## 1.2.8

### Fixed
- **The bridge never learned about a passkey it had just registered** (#1), so a
  register-then-sign-in flow on a single page (no reload) deferred the following
  `get()` to the native engine — which has no authenticator behind it and hangs the
  sign-in. `create()` now sets `brokerHas = true` on success, so the broker answers
  the same-page assertion. Regression test added (it fails against the old code:
  `Error: native get`).

## 1.2.7

### Fixed
- **The daemon follows `sites.json` when it changes, so `passkey-broker block|unblock` takes effect
  without a restart.** The block list was read once and cached in memory for the life of the
  daemon, while the CLI - a separate process - only writes the file. A host added to the block list
  therefore stayed overridable until someone restarted the service: exactly the window in which the
  bridge overrides WebAuthn on Google's sign-in and it is refused with "This browser or app may not
  be secure". The policy now re-reads the file when its mtime/size changed. A policy handed an
  explicit list (the tests, and any caller wanting a fixed policy) still owns its value. Covered by
  four tests in `tests/test_unit_broker_sites.py` (including that `block` merges an external edit
  instead of clobbering it).
- **`install.sh` restarts the daemon instead of `enable --now`.** `enable --now` starts an inactive
  unit but leaves a RUNNING one on its old code, so re-running the script (the documented way to
  update) could leave a fix looking applied while the daemon still served the previous build. It
  now enables and restarts, so an update is actually live.

## 1.2.6

### Fixed
- **An existing security key reaches the engine again; the bridge no longer swallows it.** The
  bridge overrode `navigator.credentials.get()` on every allowed host and answered only from the
  broker's own store. A credential registered elsewhere - one whose private key lives on the
  token - has no broker record, so the override turned every such ceremony into `NotAllowedError`.
  Measured: a YubiKey used as second factor on **discord.com** stopped working the moment the
  bridge installed there.

  `get()` now captures the engine's own getter before patching and, when the broker holds no
  credential for the host, defers to it - the engine drives the token directly (touch, and PIN
  where the key requires one). `create()` still goes to the broker, so registering a NEW passkey
  is unchanged. Covered by three tests in `tests/js/bridge.test.js`.

## 1.2.5

### Fixed
- **The daemon can no longer crash-loop forever on a broken venv, and the venv repairs itself.**
  `install.sh` created the venv once and thereafter only checked that `$VENV/bin/python` *exists*.
  But that file is a SYMLINK to whatever interpreter built the venv, and a version manager (mise,
  pyenv, asdf) keeps it behind a moving alias: when `.../python/latest` moved 3.14 -> 3.15, the
  symlink followed onto a 3.15 interpreter that could not see the venv's `lib/python3.14`
  site-packages. `bin/python` was still executable, so the existence test passed, nothing was
  repaired, and the daemon died at import with `ModuleNotFoundError: No module named
  'cryptography'`. `Restart=on-failure` then turned that into an **~18000-restart crash loop** -
  measured here, a 2-second CPU burn all night with the passkey service silently down.

  `tools/ensure_venv.sh` replaces the existence test with a FUNCTIONAL one (can the interpreter
  `import cryptography, fido2`?) and rebuilds the venv when it cannot, from a *resolved*
  interpreter path so the fresh venv does not follow the same alias into the next bump. A healthy
  venv is left untouched, so re-running `install.sh` stays a no-op. Covered by
  `tests/shell/test_ensure_venv.sh`.

- **The systemd unit fails instead of spinning.** `Restart=on-failure` with no limit retried a
  start-time error forever. `StartLimitIntervalSec=60` / `StartLimitBurst=5` now cap it: past five
  failed starts in a minute the unit goes `failed`, which `systemctl --user status passkey-broker`
  reports, rather than looping invisibly.

## 1.2.4

### Changed
- **The sign-in hosts are blocked again, because the bridge is refused there whatever shape it
  takes.** 1.2.3 removed that block on the theory that the refusal came from the override being
  detectable — an own property on `navigator`, plain JS functions. That theory was measured wrong:
  with the prototype-level, Proxy-wrapped override (no own property anywhere, `name`/`length`
  intact, `Function.prototype.toString` still reporting `[native code]`) Google's sign-in still
  answers **"This browser or app may not be secure"**. Whatever signal that check reads, the
  override is what trips it.

  The honest position, now written into the code and its tests: **passkeys cannot be used on the
  Google or Microsoft sign-in in this browser.** QtWebEngine cannot reach a cross-platform
  authenticator on its own (`navigator.credentials.create()` hangs, no dialog, no result), and it
  cannot override the WebAuthn API on those hosts without being refused. Password sign-in is the
  supported path there; passkeys keep working on hosts that do not check, github included.

  On an existing machine the store is set with `passkey-broker block <host>`, which needs a broker
  restart — the policy is cached in memory and the CLI writes the file.

## 1.2.3

### Fixed
- **The bridge is no longer detectable, so the sign-in hosts no longer have to be blocked.** The
  override used to be an OWN property on the navigator instance, with plain JavaScript functions:
  a page could find it with `hasOwnProperty`, and a sign-in page read it as a tampered browser
  ("This browser or app may not be secure"). It now patches `CredentialsContainer.prototype` and
  wraps the engine's own methods in a Proxy, so there is no own property to find, `name`/`length`
  are preserved, and `Function.prototype.toString` still reports `[native code]` (measured in the
  engine: the source-text form differs, `[native code]` does not). The `PublicKeyCredential`
  statics are swapped the same way instead of being overwritten with plain functions.

  The tests now model the engine faithfully: those statics EXIST (resolving false) rather than
  being absent, and `navigator.credentials` lives on a prototype, never as an own property.

- **Nothing is blocked by default any more.** `google.com` and the Microsoft sign-in hosts were on
  `DEFAULT_BLOCKED`, which made a passkey impossible on exactly the sites that use one. QtWebEngine
  cannot reach a cross-platform authenticator by itself — measured: `navigator.credentials.create()`
  against the YubiKey hangs, with no dialog and no result — so the bridge is required there, not
  forbidden. The list is still available with `passkey-broker block <host>` for a host that
  misbehaves on a given machine.

## 1.2.2

### Fixed
- **The Microsoft sign-in flow hung — it said a security window would open, and never did.** The
  bridge installed on the Microsoft sign-in hosts, Microsoft started a WebAuthn ceremony it then
  waited on, and the broker holds no credential for those sites, so the ceremony could never
  complete: the page just sat there loading. Those hosts (`login.live.com`, `account.live.com`,
  `login.microsoftonline.com`, `login.microsoft.com`, `account.microsoft.com`) are now blocked by
  default, exactly like Google. The bridge leaves them alone, Microsoft sees an ordinary browser
  with no platform authenticator, and its password flow is offered instead.
  To put a passkey on such a host, unblock it first (`passkey-broker unblock login.live.com`),
  register, then it can be blocked again.

## 1.2.1

### Fixed
- **Passkeys still failed with a security key attached — the browser asked for the wrong
  backend.** The bridge pinned `backend: 'software'` on every registration, so each browser
  ceremony went to the fingerprint-gated software backend, which a machine whose sensor the owner
  cannot use can never satisfy. The YubiKey was never consulted, which is why 1.2.0's token fix
  alone changed nothing in the browser. The bridge now sends **no** `backend` and the daemon
  chooses: a security key when one is attached, else the software key.

### Added
- `PasskeyBroker.preferred_backend()` and `TokenBackend.available()` — the key wins over a key on
  disk. `passkey-broker register/authenticate --backend` accepts `auto` (now the default), meaning
  the same thing; `--backend software|token` still forces a choice.

## 1.2.0

### Fixed
- **A FIDO2 security key no longer needs the machine's fingerprint sensor.** The broker ran the
  local fprintd check before *every* operation, token-backed ones included, so on a machine whose
  fingerprint sensor the owner cannot use, an attached security key was completely unusable. A
  token verifies the user itself — it validates the PIN and sets the UV flag from it — so the
  local check is now skipped for token credentials (reported as `delegated`) and still required
  for software ones, whose private key is a file on disk. Verified against the real hardware: a
  token registration consults the fingerprint verifier **0** times.
- **A new passkey could not be registered on a site that had none.** The 1.1.0 gate installed the
  bridge only where the broker already held a credential for the site — false precisely on the
  sites where a new passkey must be created, so registration was impossible. Installation is now a
  property of the HOST, not of the store.

### Added
- **Per-site policy** — `passkey-broker sites`, `block <host>`, `unblock <host>`. The browser
  bridge is kept out of hosts whose sign-in refuses an overridden WebAuthn API. `google.com` is
  blocked out of the box (suffix-matched, so `accounts.google.com` is covered) because Google
  answers such a browser with *"This browser or app may not be secure"*.
- `GET /has` now returns `has` (does a credential exist for this site) **and** `install` (may the
  bridge operate on this host). They are independent on purpose: installation has to stay on where
  registration happens, so it must never be gated on a credential already existing.

## 1.1.0

### Fixed
- **Google sign-in was refused ("This browser or app may not be secure") whenever the bridge was
  installed.** Overriding `navigator.credentials` on a site the broker holds no credential for
  makes Google read the browser as tampered and block the login. Reproduced against an isolated
  stock profile: bridge present with no matching credential → sign-in refused; the same profile
  with the bridge absent → sign-in fine; Microsoft was unaffected either way. The bridge now asks
  the daemon's new `GET /has` before touching WebAuthn, and leaves the page's WebAuthn completely
  untouched when it has nothing to serve there.

### Added
- `GET /has?host=<host>` — does the broker hold a credential for the asking site? Unauthenticated
  by necessity (the bridge must ask before it has cause to touch WebAuthn, and a page cannot read
  the 0600 token), but Origin-scoped: the `Origin` header must name the same host, so a page
  cannot enumerate which sites the user holds passkeys for.

## 1.0.0

First complete release of the passkey broker.

- **Daemon** (`bin/passkey-broker serve`): a token-gated loopback HTTP API on 127.0.0.1, with
  `register`, `authenticate`, `list`, `delete`, `info` and `status` commands.
- **Software backend**: an ES256 key per credential, stored 0600, with a live fprintd
  fingerprint check gating every use.
- **Token backend**: CTAP2 via python-fido2, so an attached FIDO2 security key can hold the
  private key in hardware. Supports a key with a PIN set: `PASSKEY_TOKEN_PIN` supplies it, the
  token performs user verification, and the UV flag is set by `pinUvAuthParam`. Proven against
  a real "Security Key by Yubico" (packed attestation, `UP|UV` assertion that verifies).
- **Browser bridge** (`userscripts/qute-passkey.js`): replaces `navigator.credentials.create`
  and `.get` and the `isUserVerifyingPlatformAuthenticatorAvailable` probe, so passkeys work in
  qutebrowser despite QtWebEngine having no authenticator of its own.
- **Tests**: unit, regression, integration, e2e and JS kinds, mutation testing (floor 0.80) and
  policy as code.
