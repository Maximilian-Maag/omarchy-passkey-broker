# omarchy-passkey-broker

A system-wide passkey (WebAuthn) authenticator for Omarchy.

## Why this exists

QtWebEngine **advertises** WebAuthn and provides no authenticator behind it: a probe shows
`PublicKeyCredential` as a function, `credentials.create()` as a function, and the ceremony
**never settles** — it hangs forever. `isUserVerifyingPlatformAuthenticatorAvailable()`
resolves `false`. So every Chromium-based app on such a system (qutebrowser, Electron apps,
anything embedded) has no way to run a WebAuthn ceremony. That is not a qutebrowser bug; it is
a missing system capability, which is why the fix belongs here rather than in one browser.

## What the hardware has to provide

    fido2-token -I /dev/hidraw1
      proto: 0x02 (CTAP2)      algorithms: es256, eddsa
      caps: wink, cbor, msg    options: rk        maxcredcntlst: 8
      version strings: U2F_V2, FIDO_2_0, FIDO_2_1_PRE

`rk` = resident keys, i.e. the token can store passkeys. ES256 is WebAuthn's default
algorithm. For the software backend, fprintd needs at least one enrolled fingerprint (a
"Security Key by Yubico" is used as the reference token). Both backends are physically viable;
nothing here is theoretical.

## Scope, and the one wall

An **existing** passkey cannot be used: its private key is non-exportable by design, which is
the property passkeys exist for. The broker can only serve **new** registrations. The order is
therefore: sign in once by other means, register a passkey onto the token or the
fingerprint-gated software authenticator, and every subsequent passkey sign-in goes through
the broker.

## Architecture

    app (qutebrowser bridge userscript, …)
      │  reimplements navigator.credentials.create/get, speaks JSON over loopback
      ▼
    passkey-broker daemon   (bin/broker_server.py: 127.0.0.1 + 0600 token)
      │
      ├── bin/broker.py            the policy layer (who may register, is a fingerprint required,
      │                            which credential answers an assertion)
      ├── bin/backend_token.py     CTAP2 via python-fido2; the key never leaves the hardware
      ├── bin/backend_software.py  software ES256 key (0600), user verification via fprintd
      └── bin/broker_store.py      one 0600 JSON record per credential
      ▼
    WebAuthn ceremony: CBOR, ES256, fmt "none" attestation

### One key, one channel

The daemon answers each request on its own thread, and a security key has exactly one CTAP
channel — the one its **last** INIT established. So every device interaction is serialised
(`_DEVICE_LOCK` in `bin/backend_token.py`): a ceremony that arrives while another holds the key
waits, and says the key is busy if it waits too long. Without that, two concurrent ceremonies
invalidated each other's channel and both answered `500`. Opening the device is retried once
after re-listing (a node that renumbered, a channel another process held); the ceremony inside
it never is, because `make_credential` writes a credential to the token.

### Security model

- The daemon binds **127.0.0.1 only** and every mutating route requires the token from the
  0600 `token` file. A per-user daemon plus that token is the boundary; a system-wide polkit
  daemon is a later option, not a requirement for a single-user laptop.
- The software backend keeps its private key on disk, so **possession of the file is not
  enough** — a live fingerprint check gates every use. `--no-verify` exists for headless tests
  and clears the UV flag, so an unverified credential is visible to the relying party.
- A fingerprint-gated software authenticator means anyone who can pass the fingerprint on the
  machine can sign in. That is the right trade for a laptop (it is what Windows Hello does) and
  it is a *different* thing from a synced passkey.
- `fmt: "none"` means a relying party cannot distinguish a software authenticator from a
  hardware one. That is what makes this work, and it is worth knowing.

## Install

```bash
git clone https://github.com/Maximilian-Maag/omarchy-passkey-broker ~/Work/omarchy-passkey-broker
cd ~/Work/omarchy-passkey-broker
./install.sh
```

Idempotent: re-run it after `git pull`. It installs `passkey-broker.service` as a
`systemd --user` unit, the CLI wrappers into `~/.local/bin`, and the rendered
qutebrowser bridge as a Greasemonkey script in both userscript directories. No root —
everything it writes is under your own home.

Requirements: a FIDO2 token that lists `rk` (resident keys) for the hardware backend, or
`fprintd` with an enrolled fingerprint for the software one; `libfido2`; and qutebrowser
for the bridge. `omarchy-passkey-broker status` reports which backends are usable.

## Usage

    passkey-broker status          # is the daemon running, and which build?
    passkey-broker info            # token + fingerprint capabilities, measured not assumed
    passkey-broker list            # stored credentials (never the private keys)
    passkey-broker register  --rp-id example.com     # create one from the CLI
    passkey-broker authenticate --rp-id example.com  # assert from the CLI

In qutebrowser, run `:greasemonkey-reload` once after installing, then use a site's normal
"add a passkey" flow. The bridge is re-rendered with the live port and token on every daemon
start (`bin/passkey-bridge-build`), so it never points at a dead port.

Re-running `install.sh` is safe and idempotent: it checks the venv's interpreter can actually
import `cryptography`/`fido2` and rebuilds the venv only when it cannot (a version manager
moving its `latest` Python leaves a venv that looks fine but is not — see
`tools/ensure_venv.sh`).

### The token's PIN

A security key that has a **PIN** set will refuse credential creation with
`CTAP2_ERR_PUAT_REQUIRED` (0x36) until a PIN/UV auth token is supplied — and a key like
"Security Key by Yubico" has no biometric, so the PIN *is* its user verification. The broker's
own fingerprint check is **not** a substitute: the token must be given its PIN, and only then
does it set the UV flag the relying party checks. Supply it through the environment, never
argv (argv is visible in `ps` and in shell history):

    PASSKEY_TOKEN_PIN=123456 passkey-broker register --rp-id example.com --backend token

When the environment value is **unset** and the token advertises a client PIN, a ceremony
prompts once and caches the answer for the daemon's lifetime. The prompt is the **Omarchy
menu's input mode** (`omarchy-menu-input`) whenever the shell answers, and
`systemd-ask-password` only where the menu is absent: the helper needs a desktop agent to
answer it, a bare Omarchy session has none, and the call then sat for its whole timeout and
returned nothing — which reached the relying party as a bare *"An error occurred"* on every
ceremony that needed the PIN, with nothing on screen to explain it. The menu's field is not
masked (the theme's input row shows what is typed), so `PASSKEY_TOKEN_PIN` remains the way to
keep the PIN off the screen entirely. A token with no client PIN is never prompted, and
`PASSKEY_BROKER_NO_PROMPT=1` forbids prompting entirely — for a headless service, where no
helper exists and the call simply proceeds without a PIN.

Two CTAP details are easy to get wrong and are pinned by tests, because both were hit against
real hardware: the option `uv` is for a **built-in sensor** and is rejected with
`CTAP2_ERR_UNSUPPORTED_OPTION` on a PIN-only key (a PIN sets the UV flag via
`pinUvAuthParam`), and `pinUvAuthParam` is the token **authenticating the clientDataHash**
(`protocol.authenticate(token, client_data_hash)`), not the raw token — the raw token is
answered with `CTAP2_ERR_PIN_AUTH_INVALID`.

### It stays out of the way of a page that opted out

QtWebEngine cannot complete a WebAuthn ceremony, so a companion shim (omarchy-qutebrowser's
`google-signin-compat.js`) deletes `PublicKeyCredential` and `navigator.credentials.create/get`
on the Google/Microsoft sign-in hosts, which makes those pages offer a **password** instead of a
passkey that would hang.

The bridge must not undo that. It therefore declines to install when
`window.PublicKeyCredential` is absent, or when `navigator.credentials` has no native
`create`/`get` — i.e. when the page has deliberately opted out. It advertises a platform
authenticator (`isUserVerifyingPlatformAuthenticatorAvailable → true`) whenever it installs,
and a script is only rendered at all when a daemon was listening, because
`bin/bridge_build.py` writes port 0 otherwise. Claiming an authenticator the broker cannot
serve is exactly what turns a working sign-in into *"Couldn't sign you in"*.

### A page whose policy refuses the loopback origin

A `Content-Security-Policy` governs the requests a document makes, and sites that name their
`connect-src` without the loopback origin (github.com, stripe.com) refuse every XHR to the
daemon — measured on github.com: the probe throws `NetworkError` while `/health` answers from
a shell. The policy does **not** govern a document the page *opens*, so on such a page the
bridge installs anyway and sends each ceremony through `GET /ceremony.html`, a page the daemon
serves itself. That page posts the payload from its own origin, hands the answer back over
`postMessage`, and closes. The bridge opens it from the user gesture that started
`credentials.get()`/`create()`, so the window is not treated as a popup; a browser that blocks
it anyway is reported as such rather than left hanging.

The window is a transport, not a way around the token: it accepts only `/register` and
`/authenticate`, only from the window that opened it, and the token travels in the
`postMessage` to that window and back out as the XHR header. A page that opens the ceremony
window on its own has no token, so the daemon answers `403` exactly as it does for any other
unauthenticated caller.

## Testing

The full harness is shared with the other Omarchy plugins (`tools/` is vendored byte-for-byte):

    bash tools/run_tests.sh                 # every kind, then mutation
    SKIP_MUTATION=1 bash tools/run_tests.sh # skip the slow mutation pass
    ONLY=unit,js bash tools/run_tests.sh    # a subset

| kind | location |
|------|----------|
| unit | `tests/test_unit_*.py` |
| regression | `tests/test_regression_*.py` |
| integration | `tests/test_integration_*.py` (real HTTP server, real ceremony) |
| e2e | `tests/e2e/test_*.sh` (real bridge JS → real daemon → RP-side verification) |
| js | `tests/js/*.test.js` (`node --test`, bridge in a `node:vm` page) |
| shell | `tests/shell/test_*.sh` (e.g. the venv-repair guard) |
| mutation | `tools/mutator.py` against `tests/mutation.json` |
| policy | `tools/policy_check.py` against `policy.json` |

## Phases

- **P1** daemon + CTAP2 behind it, proven against the token
- **P2** the browser bridge: a userscript replacing `navigator.credentials`, over loopback
- **P3** fprintd as the user-verification gate
- **P4** the house rules: unit + regression + integration + e2e + js, mutation ≥ 0.80,
  policy-as-code

## Known limitations

- The **hardware ceremony is proven**: a real "Security Key by Yubico" produced a `packed`
  attestation (AAGUID `149a2021…`), and an assertion whose ES256 signature verifies against the
  registered key with `UP|UV` set and an advancing sign count. It reaches the PIN/UV step, which
  means the key must be present and its PIN supplied; CI still exercises the token path against
  a fake CTAP device.
- `credentials.get()` is answered from the stored credential for the relying party's id; the
  bridge does not yet implement conditional UI (`mediation: "conditional"`).
- **A strict `Content-Security-Policy` no longer decides whether the bridge works**, and no
  longer which transport it uses. The per-host decision (`blocked`, `has`) is **baked into the
  script** `passkey-bridge-build` renders, so it needs no page request; the direct `/health`
  probe only chooses between the loopback XHR and the popup transport (see *A page whose policy
  refuses the loopback origin*). The popup costs a window that opens and closes itself per
  ceremony, and a browser that blocks it reports that instead of a hang.
- The daemon takes the token PIN from its environment (`PASSKEY_TOKEN_PIN`); when that is
  unset and the token has a client PIN, it prompts once — through the Omarchy menu's input mode
  (see *The token's PIN*) — and caches the value. `PASSKEY_BROKER_NO_PROMPT=1` disables prompting.
- The daemon **reuses its port** across restarts, because the port is baked into the browser
  userscript: a fresh port on every start left a running browser talking to nothing. Set
  `PASSKEY_BROKER_PORT` to pin one; a taken port still falls back to a free one.

## Uninstall

```bash
bash install.sh --uninstall
```

Disables and removes the `passkey-broker.service` user unit, the CLI wrappers on
`PATH`, and the rendered qutebrowser bridge in both greasemonkey directories — each
only while it is still the copy this installer wrote — then the plugin copy itself.
