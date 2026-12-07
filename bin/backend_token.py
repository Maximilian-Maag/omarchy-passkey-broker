#!/usr/bin/env python3
"""The hardware token backend: a FIDO2 security key via CTAP2.

The point of this backend is that the private key is generated on the token and never leaves
it — the assertion is produced by the hardware, and the broker only ever sees a credential id
and a signature. That is strictly stronger than the software backend, so the broker prefers a
token credential when one exists.

Two device facts shape the code:

  * **User verification is the TOKEN's job, not the broker's.** A "Security Key by Yubico"
    with a PIN set answers a credential creation with CTAP2 ``PUAT_REQUIRED`` (0x36) until a
    PIN/UV auth token is supplied — proven by probe, not assumed. The local fprintd check
    cannot substitute for that; the token must be given its PIN, and only then does it set the
    UV flag in the authenticator data a relying party checks.
  * Every device interaction is funnelled through ``_ctap()`` so the whole backend can be
    exercised in tests with a fake CTAP object: the hardware is absent most of the time (and
    always in CI), and a backend that can only be tested with a security key plugged in would
    never be tested at all.
"""
import contextlib
import hashlib
import os
import threading

import webauthn_core as w

ALG_ES256 = -7

# Where the token's PIN is read from. Not a CLI flag: a secret in argv shows up in `ps` and in
# shell history, so it comes from the environment (or, later, an interactive pinentry).
PIN_ENV = "PASSKEY_TOKEN_PIN"
# Set to "1" to forbid prompting (a headless daemon, a service, CI). The PIN itself is still
# never taken from argv — argv is visible in `ps` and lands in shell history.
NO_PROMPT_ENV = "PASSKEY_BROKER_NO_PROMPT"
ASKPASS = "systemd-ask-password"
# The Omarchy menu's input mode: a centred prompt that exists whenever the shell runs. Used
# before askpass because askpass needs an agent, and a bare Omarchy session has none.
MENU_INPUT = "omarchy-menu-input"
SHELL_CLI = "omarchy-shell"
PIN_PROMPT = "Passkey token PIN"
# Ask the menu to mask the field (omarchy PR "Mask the menu's input prompt when the caller asks
# for a secret"). An older omarchy-menu-input skips unknown arguments, so passing it is harmless
# there and masking begins as soon as the shell carries it.
MASK_FLAG = "--password"
ASKPASS_TIMEOUT = 120

# One key per machine, one CTAP channel per key, and the token keeps only the channel of its
# LAST INIT: a second thread opening the device invalidates the channel of the ceremony already
# running. The daemon answers each request on its own thread (ThreadingHTTPServer), so two
# ceremonies started at once — a page that retries while the first is still waiting for a touch,
# or a script that fires create() and get() — used to fail each other with
# ConnectionFailure("Wrong channel"), which reached the page as a bare 500 with no error text.
# Every device interaction is therefore serialised behind this lock.
_DEVICE_LOCK = threading.Lock()
# How long a second ceremony waits for the key before saying so. It has to outlast an ordinary
# ceremony — a touch and a PIN prompt — but not be unbounded: a ceremony whose user walked away
# would otherwise park every later attempt in a thread that never answers the page, and the page
# waits out its own timeout with nothing to show.
_BUSY_WAIT = ASKPASS_TIMEOUT
# Opening the device is the one step worth repeating: another process (fido2-token, a browser
# driving the key natively) can hold the channel for a moment, and the device node can renumber
# under the daemon between the list and the open. The ceremony itself is never retried —
# make_credential has a side effect on the token, so a second attempt would create a second
# credential.
_OPEN_ATTEMPTS = 2


def _ask(argv, timeout):
    """(exit code, stdout) of a prompt helper; (-1, "") when it could not be run at all."""
    import subprocess
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    return proc.returncode, (proc.stdout or "")


def _shell_alive():
    """Whether the shell answers, i.e. whether its input menu can actually appear."""
    import shutil
    exe = shutil.which(SHELL_CLI)
    return bool(exe) and _ask([exe, "-q", "shell", "ping"], 5)[0] == 0


def _prompt_argv():
    """The prompt this session can answer, as argv, or ``None`` when it offers none.

    systemd-ask-password is the canonical helper, but it only works where a desktop agent
    answers it — a bare Omarchy session has none, so the call sat for its whole timeout and
    returned nothing, which reaches the relying party as a bare *"An error occurred"* on every
    ceremony that needed the token's PIN. The Omarchy menu has an input mode that is there
    while the shell runs, so it comes first — and only when the shell answers, because an
    input menu that cannot be summoned must not become the reason no PIN is ever asked for.

    The menu draws what is typed unless it is told to mask it, and a PIN on screen is a PIN
    someone else can read. ``--password`` asks for the masked field; an ``omarchy-menu-input``
    from before that flag ignores unknown arguments, so this is safe either way and starts
    masking as soon as the shell carries it.
    """
    import shutil
    if shutil.which(MENU_INPUT) and _shell_alive():
        return [MENU_INPUT, PIN_PROMPT, MASK_FLAG]
    if shutil.which(ASKPASS):
        return [ASKPASS, "--timeout=%d" % ASKPASS_TIMEOUT, PIN_PROMPT + ":"]
    return None


def _ask_password():
    """Prompt the user for the token PIN with whatever helper this session offers, else ``""``.

    The answer is cached for the daemon's lifetime by the caller; a cancel is an empty answer,
    never a retry through a second helper.
    """
    argv = _prompt_argv()
    if not argv:
        return ""
    code, out = _ask(argv, ASKPASS_TIMEOUT + 10)
    return out.strip() if code == 0 else ""


class TokenError(Exception):
    """No usable token, or the token refused the operation."""


class NoCredential(TokenError):
    """The token answered, and holds nothing for this site.

    Separate from a refusal: "no credential here" is an ordinary state (a passkey made
    elsewhere, a site the user never enrolled with), not a failure to report as one.
    """


def _has_builtin_uv(ctap):
    """Whether the token has BUILT-IN user verification (a fingerprint/face sensor).

    This is NOT the same as ``clientPin``, and conflating them is a real bug: passing
    ``options.uv`` to a key that lacks built-in UV is answered with
    CTAP2_ERR_UNSUPPORTED_OPTION (0x2B) — proven against a "Security Key by Yubico", which has
    ``clientPin`` set but no ``uv`` option. On a PIN-only key the UV flag is set by providing
    ``pinUvAuthParam`` instead, so this only ever decides whether to ask for *built-in* UV.
    """
    try:
        return bool((ctap.info.options or {}).get("uv"))
    except AttributeError:
        return False


class TokenBackend:
    name = "token"
    # The token verifies the user ITSELF: it validates the PIN and sets the UV flag from it.
    # So the broker must not also demand the local fingerprint — on a machine whose fingerprint
    # sensor the owner cannot use, that made an attached security key completely unusable.
    self_verifies = True

    def __init__(self, ctap=None, pin=None):
        self._injected = ctap
        self._pin = pin
        # The prompt is offered at most once per process: a second ceremony reuses the cached
        # PIN rather than asking again, and a declined prompt is never repeated in a loop.
        self._prompt_tried = False

    def available(self):
        """Is a usable security key attached? (An injected one counts, for tests.)

        Used to pick the backend for a browser ceremony. A token beats a key on disk, and — the
        part that actually bit — the software backend is gated by the LOCAL fingerprint, which a
        machine whose sensor the owner cannot use can never satisfy.
        """
        if self._injected is not None:
            return True
        try:
            from fido2.hid import CtapHidDevice
        except ImportError:
            return False
        try:
            return bool(list(CtapHidDevice.list_devices()))
        except Exception:
            return False

    def _pin_promptable(self, ctap):
        """May this ceremony ask the user for a PIN? Only when the token has one at all.

        A key with no ``clientPin`` cannot use a PIN, so prompting would be a pointless prompt;
        the token's own advert is what decides, plus the opt-out and the once-per-process rule.
        """
        if self._prompt_tried or os.environ.get(NO_PROMPT_ENV) == "1":
            return False
        options = getattr(getattr(ctap, "info", None), "options", None) or {}
        return bool(options.get("clientPin"))

    def _effective_pin(self, ctap):
        """The PIN to use: the configured one, else one prompt (cached for this process)."""
        if self._pin:
            return self._pin
        if not self._pin_promptable(ctap):
            return None
        self._prompt_tried = True
        pin = _ask_password()
        if pin:
            self._pin = pin
        return self._pin

    def _open(self):
        """(open device stack, Ctap2) — the key is held open with its CTAP channel established.

        The retry covers the OPEN only (see ``_OPEN_ATTEMPTS``), never the ceremony that runs
        inside it, so a device that refused the channel is re-listed and opened again while a
        half-done ``make_credential`` is never repeated.
        """
        from fido2.ctap2 import Ctap2
        from fido2.hid import ConnectionFailure, CtapHidDevice
        last = None
        for _attempt in range(_OPEN_ATTEMPTS):
            devices = list(CtapHidDevice.list_devices())
            if not devices:
                raise TokenError("no FIDO2 security key attached")
            stack = contextlib.ExitStack()
            try:
                device = stack.enter_context(devices[0])
                return stack, Ctap2(device)
            except ConnectionFailure as exc:
                stack.close()
                last = exc
        raise TokenError(
            "the security key keeps refusing the CTAP channel (%s) — unplug it and plug it "
            "back in, then retry" % (last,))

    @contextlib.contextmanager
    def _ctap(self):
        """Yield a Ctap2 object, holding the device for the duration of the operation.

        An injected object (tests) is yielded as-is; otherwise the real HID device is opened
        for the ceremony and released as soon as it ends rather than held open by the daemon.
        Every open is serialised, and a ceremony that arrives while another holds the key
        waits — see ``_DEVICE_LOCK`` — because the token breaks the running ceremony otherwise.
        """
        if self._injected is not None:
            yield self._injected
            return
        try:
            import fido2.hid  # noqa: F401  — the import this error message names
        except ImportError as exc:                       # pragma: no cover - import guard
            raise TokenError("python-fido2 is not installed: %s" % (exc,))
        if not _DEVICE_LOCK.acquire(timeout=_BUSY_WAIT):
            raise TokenError(
                "the security key is busy with another ceremony — wait for its touch (or "
                "answer its prompt) and retry")
        try:
            stack, ctap = self._open()
            with stack:
                yield ctap
        finally:
            _DEVICE_LOCK.release()

    @staticmethod
    def _uv_params(ctap, pin):
        """(protocol, pin_uv_auth_token) for on-device UV, or (None, None) without a PIN.

        The token is asked for a PIN/UV auth token carrying the permissions this broker needs
        (make-credential and get-assertion); the token — never the broker — validates the PIN,
        and a wrong one comes back from the device as PIN_INVALID.

        Returns the *protocol* object, not just its version: the value the authenticator
        actually wants as ``pinUvAuthParam`` is the token authenticating the clientDataHash
        (``protocol.authenticate(token, client_data_hash)``). Sending the raw token is answered
        with CTAP2_ERR_PIN_AUTH_INVALID — proven against real hardware.
        """
        if not pin:
            return None, None
        from fido2.ctap2.pin import ClientPin
        client_pin = ClientPin(ctap)
        permissions = (ClientPin.PERMISSION.MAKE_CREDENTIAL
                       | ClientPin.PERMISSION.GET_ASSERTION)
        token = client_pin.get_pin_token(pin, permissions=permissions)
        return client_pin.protocol, token

    @staticmethod
    def _pin_auth(protocol, token, client_data_hash):
        """(pin_uv_param, pin_uv_protocol): the token signing this ceremony's clientDataHash."""
        if not token:
            return None, None
        return protocol.authenticate(token, client_data_hash), protocol.VERSION

    @staticmethod
    def _explain(exc, had_token):
        """Turn a CTAP refusal into something the user can act on."""
        from fido2.ctap import CtapError
        if exc.code == CtapError.ERR.PUAT_REQUIRED and not had_token:
            return TokenError(
                "the token requires a PIN to complete this ceremony, and none was entered; "
                "retry and answer the prompt, or set %s (the local fingerprint check is not a "
                "substitute — the token does the UV)" % PIN_ENV)
        if exc.code == CtapError.ERR.PIN_INVALID:
            return TokenError("the token rejected the PIN (PIN_INVALID)")
        if exc.code == CtapError.ERR.PIN_AUTH_BLOCKED:
            return TokenError("the token has blocked PIN authentication (too many attempts)")
        if exc.code == CtapError.ERR.NO_CREDENTIALS:
            return NoCredential("the token holds no credential for this site")
        return TokenError("token refused the ceremony: %s" % (exc,))

    def register(self, rp_id, client_data_bytes, user_handle=b"", uv=True):
        from fido2.ctap import CtapError
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        user = {"id": user_handle or os.urandom(16), "name": "passkey"}
        with self._ctap() as ctap:
            protocol, token = self._uv_params(ctap, self._effective_pin(ctap))
            options = {"rk": True}
            # A PIN supplies UV through pin_uv_param and the authenticator sets the UV flag
            # itself; asking for options.uv as well is rejected on a key without built-in UV.
            # options.uv is therefore only ever for a genuine built-in sensor.
            if not token and uv and _has_builtin_uv(ctap):
                options["uv"] = True
            pin_uv_param, pin_uv_protocol = self._pin_auth(protocol, token, client_data_hash)
            try:
                att = ctap.make_credential(client_data_hash, {"id": rp_id, "name": rp_id}, user,
                                           [{"type": "public-key", "alg": ALG_ES256}],
                                           options=options,
                                           pin_uv_param=pin_uv_param,
                                           pin_uv_protocol=pin_uv_protocol)
            except CtapError as exc:
                raise self._explain(exc, token)
        cred_data = att.auth_data.credential_data
        att_obj = w.attestation_object(bytes(att.auth_data), fmt=att.fmt, att_stmt=att.att_stmt)
        record = {
            "cred_id": w.b64u_encode(cred_data.credential_id),
            "rp_id": rp_id,
            "backend": self.name,
            "alg": ALG_ES256,
            "aaguid": bytes(cred_data.aaguid).hex(),
            "sign_count": int(att.auth_data.counter),
            "user_handle": w.b64u_encode(user["id"]),
            # Whether the TOKEN performed user verification (it did iff a PIN/UV auth token was
            # used). This is what the credential's UV flag actually is — distinct from the
            # broker's local fingerprint check, and previously mis-reported as the latter.
            "uv": bool(token),
            # No private key: it lives on the token. That absence is the whole point.
        }
        response = w.public_key_credential(cred_data.credential_id, att_obj, client_data_bytes,
                                           transports=["usb"])
        return record, response

    def authenticate(self, record, client_data_bytes, uv=True):
        from fido2.ctap import CtapError
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        cred_id = w.b64u_decode(record["cred_id"])
        allow = [{"type": "public-key", "id": cred_id}]
        with self._ctap() as ctap:
            protocol, token = self._uv_params(ctap, self._effective_pin(ctap))
            if not token and uv and _has_builtin_uv(ctap):
                options = {"uv": True}
            else:
                options = None
            pin_uv_param, pin_uv_protocol = self._pin_auth(protocol, token, client_data_hash)
            try:
                assertion = ctap.get_assertion(record["rp_id"], client_data_hash,
                                               allow_list=allow, options=options or None,
                                               pin_uv_param=pin_uv_param,
                                               pin_uv_protocol=pin_uv_protocol)
            except CtapError as exc:
                raise self._explain(exc, token)
        auth_data = bytes(assertion.auth_data)
        handle = assertion.user.get("id") if assertion.user else None
        response = w.assertion_response(cred_id, auth_data, client_data_bytes,
                                        assertion.signature, user_handle=handle)
        return {"sign_count": int(assertion.auth_data.counter),
                "uv": bool(token)}, response

    def authenticate_any(self, rp_id, client_data_bytes, allow_ids=None, uv=True):
        """Sign with a credential the token holds, whether this broker created it or not.

        A hardware key routinely carries passkeys made somewhere else — another browser,
        another machine — and the broker has no record of them, nor does it need one: with an
        allowList the token signs with the matching credential, with no allowList it returns
        the discoverable credential for the rpId. The assertion is forwarded as-is, because the
        relying party holds the public key and does the verifying.

        Returns ({"uv": bool}, response); the credential id in the response is the token's.
        """
        from fido2.ctap import CtapError
        client_data_hash = hashlib.sha256(client_data_bytes).digest()
        allow = ([{"type": "public-key", "id": w.b64u_decode(i)} for i in allow_ids]
                 if allow_ids else None)
        with self._ctap() as ctap:
            protocol, token = self._uv_params(ctap, self._effective_pin(ctap))
            options = None
            if not token and uv and _has_builtin_uv(ctap):
                options = {"uv": True}
            pin_uv_param, pin_uv_protocol = self._pin_auth(protocol, token, client_data_hash)
            try:
                assertion = ctap.get_assertion(rp_id, client_data_hash, allow_list=allow,
                                               options=options,
                                               pin_uv_param=pin_uv_param,
                                               pin_uv_protocol=pin_uv_protocol)
            except CtapError as exc:
                raise self._explain(exc, token)
        cred_id = bytes(assertion.credential["id"])
        handle = assertion.user.get("id") if assertion.user else None
        response = w.assertion_response(cred_id, bytes(assertion.auth_data), client_data_bytes,
                                        assertion.signature, user_handle=handle)
        return {"uv": bool(token) or bool(options)}, response
