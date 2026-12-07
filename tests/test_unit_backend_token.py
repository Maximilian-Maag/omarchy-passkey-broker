#!/usr/bin/env python3
"""Unit tests for the CTAP2 token backend, driven by a fake CTAP device.

The real security key is not attached most of the time — and never in CI — so the backend is
written to be exercised through an injected Ctap2-like object. The fake is built from real
python-fido2 data classes (AttestedCredentialData / AuthenticatorData) so the shapes match what
the hardware actually returns, rather than from ad-hoc dicts that would let a real mismatch
through.
"""
import builtins
import hashlib
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "bin"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # tests/ (for _isolation)
from _isolation import isolate  # noqa: E402

setUpModule, tearDownModule = isolate()
import webauthn_core as w  # noqa: E402
import backend_token  # noqa: E402
from backend_token import TokenBackend, TokenError, _has_builtin_uv  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fido2.cose import ES256  # noqa: E402
from fido2.webauthn import AttestedCredentialData, AuthenticatorData  # noqa: E402

CLIENT_CREATE = w.client_data("webauthn.create", "Y2hhbGxlbmdl", "https://example.com")
CLIENT_GET = w.client_data("webauthn.get", "Y2hhbGxlbmdl", "https://example.com")


def make_credential_data(cred_id=b"token-cred-id"):
    key = ec.generate_private_key(ec.SECP256R1())
    cose = ES256.from_cryptography_key(key.public_key())
    return AttestedCredentialData.create(b"\xaa" * 16, cred_id, cose)


class FakeInfo:
    def __init__(self, options):
        self.options = options


class FakeAttestation:
    def __init__(self, auth_data, fmt="packed", att_stmt=None):
        self.auth_data = auth_data
        self.fmt = fmt
        self.att_stmt = att_stmt if att_stmt is not None else {"alg": -7, "sig": b"x"}


class FakeAssertion:
    def __init__(self, auth_data, signature, user=None, credential=None):
        self.auth_data = auth_data
        self.signature = signature
        self.user = user
        # CTAP2 returns the credential it signed with — for a pass-through the broker has no
        # record to take the id from, so it comes from here.
        self.credential = credential or {"id": b"token-cred-id", "type": "public-key"}


class FakeCtap:
    def __init__(self, options=None, user_handle=b"\x01\x02", fmt="packed"):
        self.info = FakeInfo(options if options is not None else {"rk": True})
        self.calls = []
        self._cred_data = make_credential_data()
        self._user_handle = user_handle
        self._fmt = fmt

    def make_credential(self, client_data_hash, rp, user, key_params, exclude_list=None,
                        extensions=None, options=None, **kwargs):
        self.calls.append(("make_credential", rp, user, key_params, options))
        ad = AuthenticatorData.create(
            w.rp_id_hash(rp["id"]),
            AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT, 0, bytes(self._cred_data))
        return FakeAttestation(ad, self._fmt)

    def get_assertion(self, rp_id, client_data_hash, allow_list=None, options=None, **kwargs):
        self.calls.append(("get_assertion", rp_id, allow_list, options))
        ad = AuthenticatorData.create(w.rp_id_hash(rp_id), AuthenticatorData.FLAG.UP, 4, b"")
        return FakeAssertion(ad, b"signature-bytes", {"id": self._user_handle, "name": "u"})


class UvSupport(unittest.TestCase):
    def test_uv_option(self):
        self.assertTrue(_has_builtin_uv(FakeCtap({"uv": True})))

    def test_client_pin_is_not_builtin_uv(self):
        # clientPin alone means a PIN, which is supplied via pin_uv_param, NOT options.uv;
        # treating it as built-in UV makes makeCredential fail with UNSUPPORTED_OPTION
        self.assertFalse(_has_builtin_uv(FakeCtap({"clientPin": True})))

    def test_rk_only_is_not_uv(self):
        self.assertFalse(_has_builtin_uv(FakeCtap({"rk": True})))

    def test_missing_options_is_false(self):
        self.assertFalse(_has_builtin_uv(FakeCtap(None)))

    def test_no_info_attribute_is_false(self):
        class Bare:
            pass
        self.assertFalse(_has_builtin_uv(Bare()))


class Register(unittest.TestCase):
    def test_record_has_no_private_key(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        self.assertNotIn("private_pem", rec)          # the whole point of the token backend
        self.assertEqual(rec["backend"], "token")

    def test_record_metadata(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        self.assertEqual(rec["rp_id"], "example.com")
        self.assertEqual(rec["alg"], -7)
        self.assertEqual(rec["aaguid"], "aa" * 16)

    def test_user_handle_is_preserved(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"u1")
        self.assertEqual(w.b64u_decode(rec["user_handle"]), b"u1")

    def test_absent_user_handle_gets_a_generated_one(self):
        # with no handle the token must still be given a NON-empty user id (an empty id is
        # rejected / meaningless), so this is not allowed to collapse to the empty bytes
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE)
        self.assertTrue(rec["user_handle"])
        self.assertEqual(len(w.b64u_decode(rec["user_handle"])), 16)

    def test_rk_requested(self):
        ctap = FakeCtap()
        TokenBackend(ctap=ctap).register("example.com", CLIENT_CREATE, b"user-1")
        method, rp, user, key_params, options = ctap.calls[0]
        self.assertEqual(method, "make_credential")
        self.assertTrue(options["rk"])
        self.assertEqual(key_params[0]["alg"], -7)

    def test_uv_only_requested_when_supported(self):
        plain = FakeCtap({"rk": True})
        TokenBackend(ctap=plain).register("example.com", CLIENT_CREATE, uv=True)
        self.assertNotIn("uv", plain.calls[0][4])
        capable = FakeCtap({"rk": True, "uv": True})
        TokenBackend(ctap=capable).register("example.com", CLIENT_CREATE, uv=True)
        self.assertTrue(capable.calls[0][4]["uv"])

    def test_uv_flag_false_never_requested(self):
        capable = FakeCtap({"rk": True, "uv": True})
        TokenBackend(ctap=capable).register("example.com", CLIENT_CREATE, uv=False)
        self.assertNotIn("uv", capable.calls[0][4])

    def test_response_shape(self):
        be = TokenBackend(ctap=FakeCtap())
        _, resp = be.register("example.com", CLIENT_CREATE, b"user-1")
        self.assertEqual(resp["type"], "public-key")
        self.assertEqual(resp["response"]["transports"], ["usb"])
        self.assertEqual(w.b64u_decode(resp["response"]["clientDataJSON"]), CLIENT_CREATE)

    def test_attestation_object_format_preserved(self):
        be = TokenBackend(ctap=FakeCtap(fmt="packed"))
        _, resp = be.register("example.com", CLIENT_CREATE)
        from fido2 import cbor
        att = cbor.decode(w.b64u_decode(resp["response"]["attestationObject"]))
        self.assertEqual(att["fmt"], "packed")
        self.assertEqual(att["attStmt"], {"alg": -7, "sig": b"x"})

    def test_client_data_hash_is_sha256(self):
        seen = {}

        class C(FakeCtap):
            def make_credential(self, cdh, rp, user, kp, **kw):
                seen["cdh"] = cdh
                return super().make_credential(cdh, rp, user, kp, **kw)
        TokenBackend(ctap=C()).register("example.com", CLIENT_CREATE)
        self.assertEqual(seen["cdh"], hashlib.sha256(CLIENT_CREATE).digest())


class PinPrompt(unittest.TestCase):
    """The interactive PIN prompt: offered once, only when the token has a client PIN, and the
    value is cached for the process — never taken from argv."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.bindir = pathlib.Path(self.tmp.name)
        self.calls = pathlib.Path(self.tmp.name) / "prompts"
        stub = self.bindir / "systemd-ask-password"
        stub.write_text('#!/bin/bash\necho "$@" >> "%s"\nprintf "%%s\\n" "246810"\n'
                        % self.calls)
        stub.chmod(0o755)
        saved = os.environ.get("PATH")
        self.addCleanup(lambda: os.environ.__setitem__("PATH", saved) if saved is not None
                        else os.environ.pop("PATH", None))
        os.environ["PATH"] = "%s:%s" % (self.bindir, saved or "")
        for var in ("PASSKEY_TOKEN_PIN", "PASSKEY_BROKER_NO_PROMPT"):
            prev = os.environ.pop(var, None)
            self.addCleanup(lambda v=var, p=prev: os.environ.__setitem__(v, p) if p is not None
                            else os.environ.pop(v, None))
        # Which helper gets asked is PromptChoice's subject; here the askpass stub IS the
        # prompt, so pin the choice instead of letting it depend on whether this machine
        # happens to have the menu (a real prompt must never open during a test run).
        p = mock.patch("backend_token._prompt_argv", side_effect=self._prompt_argv)
        p.start()
        self.addCleanup(p.stop)

    def _prompt_argv(self):
        """The askpass stub, but only while its directory is actually on PATH.

        `PATH` is the thing under test in the no-helper case, so the stub must not win by
        absolute path there — "no helper" has to mean no prompt.
        """
        stub = self.bindir / "systemd-ask-password"
        dirs = os.environ.get("PATH", "").split(":")
        return [str(stub), "--timeout=120", "Passkey token PIN:"] if str(self.bindir) in dirs else None

    def prompts(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_a_client_pin_token_is_prompted_once_and_cached(self):
        # The prompt is asked through the token's advert, so it is exercised directly rather
        # than through a full CTAP PIN exchange the fake device does not implement.
        ctap = FakeCtap({"rk": True, "clientPin": True})
        be = TokenBackend(ctap=ctap)
        self.assertEqual(be._effective_pin(ctap), "246810")
        self.assertEqual(be._effective_pin(ctap), "246810", "the second call uses the cache")
        self.assertEqual(len(self.prompts()), 1, "the user is asked exactly once")
        self.assertEqual(be._pin, "246810")
        self.assertIn("--timeout=120", self.prompts()[0],
                      "the prompt carries the helper's own timeout")

    def test_a_token_without_client_pin_is_never_prompted(self):
        ctap = FakeCtap({"rk": True})
        self.assertIsNone(TokenBackend(ctap=ctap)._effective_pin(ctap))
        self.assertEqual(self.prompts(), [], "a PIN-less token must not prompt")

    def test_a_configured_pin_is_used_without_prompting(self):
        ctap = FakeCtap({"rk": True, "clientPin": True})
        be = TokenBackend(ctap=ctap, pin="999999")
        self.assertEqual(be._effective_pin(ctap), "999999")
        self.assertEqual(self.prompts(), [])

    def test_prompting_can_be_forbidden(self):
        os.environ["PASSKEY_BROKER_NO_PROMPT"] = "1"
        ctap = FakeCtap({"rk": True, "clientPin": True})
        self.assertIsNone(TokenBackend(ctap=ctap)._effective_pin(ctap))
        self.assertEqual(self.prompts(), [], "the opt-out must be honoured")

    def test_no_askpass_helper_means_no_prompt_and_no_crash(self):
        os.environ["PATH"] = str(self.bindir / "empty")
        be = TokenBackend(ctap=FakeCtap({"rk": True, "clientPin": True}))
        rec, _ = be.register("example.com", CLIENT_CREATE, b"u1")   # must not raise
        self.assertIsNone(be._pin)
        self.assertEqual(rec["uv"], False, "with no PIN there is no token-verified UV")


class Authenticate(unittest.TestCase):
    def test_response_uses_record_cred_id(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        _, resp = be.authenticate(rec, CLIENT_GET)
        self.assertEqual(resp["id"], rec["cred_id"])

    def test_sign_count_from_counter(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        updates, resp = be.authenticate(rec, CLIENT_GET)
        self.assertEqual(updates["sign_count"], 4)

    def test_user_handle_from_assertion(self):
        be = TokenBackend(ctap=FakeCtap(user_handle=b"\x09\x08"))
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        _, resp = be.authenticate(rec, CLIENT_GET)
        self.assertEqual(w.b64u_decode(resp["response"]["userHandle"]), b"\x09\x08")

    def test_no_user_omits_handle(self):
        be = TokenBackend(ctap=FakeCtap())
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")

        class NoUser(FakeCtap):
            def get_assertion(self, rp_id, cdh, allow_list=None, options=None, **kw):
                self.calls.append(("get_assertion", rp_id, allow_list, options))
                ad = AuthenticatorData.create(w.rp_id_hash(rp_id),
                                              AuthenticatorData.FLAG.UP, 1, b"")
                return FakeAssertion(ad, b"sig", None)
        rec2, _ = TokenBackend(ctap=NoUser()).register("example.com", CLIENT_CREATE)
        _, resp = TokenBackend(ctap=NoUser()).authenticate(rec2, CLIENT_GET)
        self.assertNotIn("userHandle", resp["response"])
        self.assertEqual(rec["cred_id"], rec["cred_id"])   # silence unused

    def test_allow_list_uses_stored_cred_id(self):
        ctap = FakeCtap()
        be = TokenBackend(ctap=ctap)
        rec, _ = be.register("example.com", CLIENT_CREATE, b"user-1")
        ctap.calls.clear()
        be.authenticate(rec, CLIENT_GET)
        method, rp_id, allow, options = ctap.calls[0]
        self.assertEqual(method, "get_assertion")
        self.assertEqual(rp_id, "example.com")
        self.assertEqual(allow[0]["id"], w.b64u_decode(rec["cred_id"]))


class AuthenticateAny(unittest.TestCase):
    def test_signs_with_credential_the_store_does_not_hold(self):
        ctap = FakeCtap({"rk": True, "uv": True})
        info, resp = TokenBackend(ctap=ctap).authenticate_any("example.com", CLIENT_GET)
        self.assertTrue(info["uv"])
        self.assertEqual(resp["id"], w.b64u_encode(b"token-cred-id"))
        self.assertEqual(resp["response"]["authenticatorData"],
                         w.b64u_encode(bytes(ctap.get_assertion("example.com", b"").auth_data)))

    def test_allow_list_is_decoded_for_ctap(self):
        ctap = FakeCtap()
        TokenBackend(ctap=ctap).authenticate_any("example.com", CLIENT_GET, allow_ids=["Y2FsbA"])
        method, rp_id, allow, options = ctap.calls[0]
        self.assertEqual(allow, [{"type": "public-key", "id": b"call"}])

    def test_empty_allow_list_reaches_ctap_as_none(self):
        ctap = FakeCtap()
        TokenBackend(ctap=ctap).authenticate_any("example.com", CLIENT_GET, allow_ids=None)
        self.assertIsNone(ctap.calls[0][2])

    def test_ctap_no_credentials_becomes_no_credential_error(self):
        class EmptyKey(FakeCtap):
            def get_assertion(self, *a, **k):
                from fido2.ctap import CtapError
                raise CtapError(CtapError.ERR.NO_CREDENTIALS)

        with self.assertRaises(backend_token.NoCredential):
            TokenBackend(ctap=EmptyKey()).authenticate_any("example.com", CLIENT_GET)


class NoDevice(unittest.TestCase):
    def test_missing_device_raises_token_error(self):
        import fido2.hid
        original = fido2.hid.CtapHidDevice.list_devices
        fido2.hid.CtapHidDevice.list_devices = staticmethod(lambda: [])
        try:
            with self.assertRaises(TokenError):
                TokenBackend().register("example.com", CLIENT_CREATE)
        finally:
            fido2.hid.CtapHidDevice.list_devices = original


class RealDevicePath(unittest.TestCase):
    """Exercise the non-injected path: the code that opens the real HID device and wraps it in
    Ctap2. Both the device list lookup and the Ctap2 constructor are faked, so the code path
    runs without hardware — which is also the only way to catch an off-by-one in the device
    selection."""

    def test_the_one_attached_device_is_the_one_used(self):
        import fido2.ctap2
        import fido2.hid

        class FakeDev:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        fake = FakeCtap({"rk": True})
        orig_list = fido2.hid.CtapHidDevice.list_devices
        orig_ctap = fido2.ctap2.Ctap2
        fido2.hid.CtapHidDevice.list_devices = staticmethod(lambda: [FakeDev()])
        fido2.ctap2.Ctap2 = lambda dev: fake
        try:
            rec, _ = TokenBackend().register("example.com", CLIENT_CREATE)
            self.assertEqual(rec["backend"], "token")
        finally:
            fido2.hid.CtapHidDevice.list_devices = orig_list
            fido2.ctap2.Ctap2 = orig_ctap

    def test_register_defaults_to_requesting_uv_when_capable(self):
        capable = FakeCtap({"rk": True, "uv": True})
        TokenBackend(ctap=capable).register("example.com", CLIENT_CREATE)   # no uv arg
        self.assertTrue(capable.calls[0][4]["uv"])


class AuthenticateUv(unittest.TestCase):
    """The uv decision on the assertion path, against a token that COULD verify: it must be
    requested exactly when asked for, and not otherwise."""

    def _assertion_options(self, uv):
        capable = FakeCtap({"rk": True, "uv": True})
        be = TokenBackend(ctap=capable)
        rec, _ = be.register("example.com", CLIENT_CREATE)
        capable.calls.clear()
        be.authenticate(rec, CLIENT_GET, uv=uv)
        return capable.calls[0][3]

    def test_uv_requested_when_capable(self):
        self.assertEqual(self._assertion_options(True), {"uv": True})

    def test_uv_not_requested_when_false(self):
        self.assertIsNone(self._assertion_options(False))


class PinSupport(unittest.TestCase):
    """The token's PIN path. This key (clientPin set) refuses a ceremony with PUAT_REQUIRED
    until a PIN/UV auth token is supplied, so the backend must obtain one and pass it through,
    and report a missing/incorrect PIN clearly rather than as an opaque CTAP code."""

    class RecordingCtap(FakeCtap):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.kwargs = []

        def make_credential(self, *a, **kw):
            self.kwargs.append(kw)
            return super().make_credential(*a, **kw)

        def get_assertion(self, *a, **kw):
            self.kwargs.append(kw)
            return super().get_assertion(*a, **kw)

    def test_no_pin_yields_no_uv_params(self):
        self.assertEqual(TokenBackend()._uv_params(FakeCtap(), None), (None, None))

    def test_pin_auth_signs_the_client_data_hash(self):
        class Proto:
            VERSION = 1

            @staticmethod
            def authenticate(token, message):
                return b"SIG(" + token + b"," + message + b")"

        param, protocol = TokenBackend._pin_auth(Proto(), b"tok", b"hash")
        self.assertEqual(param, b"SIG(tok,hash)")
        self.assertEqual(protocol, 1)

    def test_pin_auth_is_absent_without_a_token(self):
        # no token -> no pinUvAuthParam at all (not the raw None-as-value)
        self.assertEqual(TokenBackend._pin_auth(object(), None, b"hash"), (None, None))

    def test_pin_produces_a_token_and_protocol(self):
        import fido2.ctap2.pin as pinmod

        class FakeClientPin:
            PERMISSION = pinmod.ClientPin.PERMISSION

            def __init__(self, ctap):
                self.protocol = type("P", (), {"VERSION": 3})()
                self.seen = {}

            def get_pin_token(self, value, permissions=None):
                self.seen["pin"] = value
                self.seen["permissions"] = permissions
                return b"pin-token"

        original = pinmod.ClientPin
        pinmod.ClientPin = FakeClientPin
        try:
            proto, token = TokenBackend()._uv_params(FakeCtap(), "123456")
        finally:
            pinmod.ClientPin = original
        self.assertEqual(token, b"pin-token")
        self.assertEqual(proto.VERSION, 3)

    def test_register_passes_the_pin_token(self):
        import fido2.ctap2.pin as pinmod

        class Proto:
            VERSION = 2

            @staticmethod
            def authenticate(token, message):
                return b"auth"

        class FakeClientPin:
            PERMISSION = pinmod.ClientPin.PERMISSION

            def __init__(self, ctap):
                self.protocol = Proto()

            def get_pin_token(self, value, permissions=None):
                return b"tok"

        ctap = self.RecordingCtap({"rk": True, "clientPin": True})
        original = pinmod.ClientPin
        pinmod.ClientPin = FakeClientPin
        try:
            TokenBackend(ctap=ctap, pin="123456").register("example.com", CLIENT_CREATE)
        finally:
            pinmod.ClientPin = original
        self.assertEqual(ctap.kwargs[0]["pin_uv_param"], b"auth")
        self.assertEqual(ctap.kwargs[0]["pin_uv_protocol"], 2)
        # with a PIN the UV flag is set by pinUvAuthParam — options.uv must NOT be sent, or a
        # key without built-in UV answers UNSUPPORTED_OPTION
        self.assertNotIn("uv", ctap.calls[0][4])

    def test_authenticate_passes_the_pin_token(self):
        import fido2.ctap2.pin as pinmod

        class Proto:
            VERSION = 2

            @staticmethod
            def authenticate(token, message):
                return b"auth"

        class FakeClientPin:
            PERMISSION = pinmod.ClientPin.PERMISSION

            def __init__(self, ctap):
                self.protocol = Proto()

            def get_pin_token(self, value, permissions=None):
                return b"tok"

        ctap = self.RecordingCtap({"rk": True, "clientPin": True})
        original = pinmod.ClientPin
        pinmod.ClientPin = FakeClientPin
        try:
            be = TokenBackend(ctap=ctap, pin="123456")
            rec, _ = be.register("example.com", CLIENT_CREATE)
            ctap.kwargs.clear()
            be.authenticate(rec, CLIENT_GET)
        finally:
            pinmod.ClientPin = original
        self.assertEqual(ctap.kwargs[0]["pin_uv_param"], b"auth")


class ErrorTranslation(unittest.TestCase):
    def _err(self, code):
        from fido2.ctap import CtapError
        return CtapError(code)

    def test_puat_required_without_pin_names_the_env_var(self):
        from backend_token import PIN_ENV
        exc = TokenBackend._explain(self._err(0x36), None)
        self.assertIsInstance(exc, TokenError)
        self.assertIn(PIN_ENV, str(exc))

    def test_puat_required_with_a_pin_is_not_blamed_on_the_pin(self):
        exc = TokenBackend._explain(self._err(0x36), b"tok")
        self.assertNotIn("set PASSKEY", str(exc))

    def test_pin_invalid_is_reported(self):
        exc = TokenBackend._explain(self._err(0x31), b"tok")
        self.assertIn("PIN_INVALID", str(exc))

    def test_pin_auth_blocked_is_reported(self):
        exc = TokenBackend._explain(self._err(0x34), b"tok")
        self.assertIn("blocked", str(exc))

    def test_other_errors_are_generic(self):
        exc = TokenBackend._explain(self._err(0x01), None)
        self.assertIn("refused", str(exc))


class TokenUvReporting(unittest.TestCase):
    """The record/updates the token backend returns must carry the token's OWN uv outcome, so
    the broker reports what the authenticator did rather than the local fingerprint check."""

    @staticmethod
    def _client_pin():
        import fido2.ctap2.pin as pinmod

        class Proto:
            VERSION = 1

            @staticmethod
            def authenticate(token, message):
                return b"auth"

        class FakeClientPin:
            PERMISSION = pinmod.ClientPin.PERMISSION

            def __init__(self, ctap):
                self.protocol = Proto()

            def get_pin_token(self, value, permissions=None):
                return b"tok"

        return pinmod, FakeClientPin

    def test_register_with_pin_records_uv(self):
        pinmod, fake = self._client_pin()
        original = pinmod.ClientPin
        pinmod.ClientPin = fake
        try:
            rec, _ = TokenBackend(ctap=FakeCtap({"rk": True}), pin="123456").register(
                "example.com", CLIENT_CREATE)
        finally:
            pinmod.ClientPin = original
        self.assertTrue(rec["uv"])

    def test_register_without_pin_records_no_uv(self):
        rec, _ = TokenBackend(ctap=FakeCtap({"rk": True})).register("example.com",
                                                                    CLIENT_CREATE)
        self.assertFalse(rec["uv"])

    def test_authenticate_reports_token_uv(self):
        pinmod, fake = self._client_pin()
        original = pinmod.ClientPin
        pinmod.ClientPin = fake
        try:
            be = TokenBackend(ctap=FakeCtap({"rk": True}), pin="123456")
            rec, _ = be.register("example.com", CLIENT_CREATE)
            updates, _ = be.authenticate(rec, CLIENT_GET)
        finally:
            pinmod.ClientPin = original
        self.assertTrue(updates["uv"])

    def test_authenticate_without_pin_reports_no_uv(self):
        be = TokenBackend(ctap=FakeCtap({"rk": True}))
        rec, _ = be.register("example.com", CLIENT_CREATE)
        updates, _ = be.authenticate(rec, CLIENT_GET)
        self.assertFalse(updates["uv"])


class VerificationContract(unittest.TestCase):
    """The broker reads ``self_verifies`` to decide whether to run the LOCAL fingerprint check.
    A token validates the user itself (its PIN, which sets the UV flag), so requiring fprintd as
    well made an attached key unusable on a machine whose sensor the owner cannot use — the bug
    this flags against. Getting it wrong the other way would report unverified keys as verified.
    """

    def test_the_token_verifies_itself(self):
        self.assertTrue(TokenBackend().self_verifies)


class Availability(unittest.TestCase):
    """``available()`` decides whether a browser ceremony is sent to the KEY. Getting it wrong in
    either direction breaks the user: claiming a key that is not there fails the ceremony, and
    missing one that IS attached sends them to the fingerprint gate they cannot satisfy."""

    def test_true_when_a_key_was_injected(self):
        self.assertTrue(TokenBackend(ctap=object()).available())

    def test_true_when_a_device_is_attached(self):
        from fido2.hid import CtapHidDevice
        with mock.patch.object(CtapHidDevice, "list_devices", staticmethod(lambda: [object()])):
            self.assertTrue(TokenBackend().available())

    def test_false_when_no_device_is_attached(self):
        from fido2.hid import CtapHidDevice
        with mock.patch.object(CtapHidDevice, "list_devices", staticmethod(lambda: [])):
            self.assertFalse(TokenBackend().available())

    def test_false_when_the_device_list_errors(self):
        from fido2.hid import CtapHidDevice

        def boom():
            raise OSError("no hidraw")

        with mock.patch.object(CtapHidDevice, "list_devices", staticmethod(boom)):
            self.assertFalse(TokenBackend().available())

    def test_false_when_fido2_is_not_installed(self):
        real_import = builtins.__import__

        def fake(name, *args, **kwargs):
            if name == "fido2.hid":
                raise ImportError("python-fido2 is not installed")
            return real_import(name, *args, **kwargs)

        with mock.patch.object(builtins, "__import__", fake):
            self.assertFalse(TokenBackend().available())


class PromptChoice(unittest.TestCase):
    """Which helper the token PIN comes from, and that a missing one costs no wait.

    Pinned bug: systemd-ask-password needs a desktop agent to answer it, and a bare Omarchy
    session has none — so the call sat for its whole 120 s timeout and returned nothing, and
    every token ceremony died at the relying party as a bare "An error occurred" with no way
    to find out why. The menu's input mode is a prompt that actually appears here.
    """

    def patch(self, which, answers):
        """Patch PATH lookups and the helper runner; return the recorded calls."""
        calls = []

        def run(argv, timeout):
            calls.append((argv, timeout))
            return answers.get(os.path.basename(argv[0]), (-1, ""))

        for p in (mock.patch("shutil.which",
                             side_effect=lambda name: "/usr/bin/" + name if name in which else None),
                  mock.patch("backend_token._ask", side_effect=run)):
            p.start()
            self.addCleanup(p.stop)
        return calls

    def test_the_menu_prompt_is_used_when_the_shell_answers(self):
        calls = self.patch({"omarchy-menu-input", "omarchy-shell"},
                           {"omarchy-shell": (0, "ok\n"),
                            "omarchy-menu-input": (0, "123456\n")})
        self.assertEqual(backend_token._ask_password(), "123456")
        self.assertEqual(os.path.basename(calls[0][0][0]), "omarchy-shell")   # liveness first
        self.assertEqual(os.path.basename(calls[1][0][0]), "omarchy-menu-input")

    def test_the_menu_gets_the_pin_prompt_text(self):
        calls = self.patch({"omarchy-menu-input", "omarchy-shell"},
                           {"omarchy-shell": (0, "ok\n"), "omarchy-menu-input": (0, "1\n")})
        backend_token._ask_password()
        self.assertEqual(calls[1][0][1], backend_token.PIN_PROMPT)

    def test_the_menu_is_asked_to_mask_what_is_typed(self):
        # The menu draws its field in clear unless told otherwise, and a PIN on screen is a PIN
        # someone else can read; `--password` is the flag that masks it.
        calls = self.patch({"omarchy-menu-input", "omarchy-shell"},
                           {"omarchy-shell": (0, "ok\n"), "omarchy-menu-input": (0, "1\n")})
        backend_token._ask_password()
        self.assertEqual(calls[1][0],
                         [backend_token.MENU_INPUT, backend_token.PIN_PROMPT,
                          backend_token.MASK_FLAG])

    def test_the_askpass_fallback_is_not_given_the_menu_flag(self):
        # askpass takes no such argument; it is a different program with its own masking.
        calls = self.patch({"systemd-ask-password"}, {"systemd-ask-password": (0, "1\n")})
        backend_token._ask_password()
        self.assertNotIn(backend_token.MASK_FLAG, calls[0][0])

    def test_a_dead_shell_falls_back_to_askpass(self):
        calls = self.patch({"omarchy-menu-input", "omarchy-shell", "systemd-ask-password"},
                           {"omarchy-shell": (1, ""), "systemd-ask-password": (0, "654321\n")})
        self.assertEqual(backend_token._ask_password(), "654321")
        self.assertEqual(os.path.basename(calls[-1][0][0]), "systemd-ask-password")

    def test_a_cancel_does_not_ask_a_second_helper(self):
        calls = self.patch({"omarchy-menu-input", "omarchy-shell", "systemd-ask-password"},
                           {"omarchy-shell": (0, "ok\n"), "omarchy-menu-input": (1, "")})
        self.assertEqual(backend_token._ask_password(), "")
        self.assertEqual([os.path.basename(c[0][0]) for c in calls],
                         ["omarchy-shell", "omarchy-menu-input"])

    def test_no_helper_means_no_prompt_and_no_wait(self):
        calls = self.patch(set(), {})
        self.assertEqual(backend_token._ask_password(), "")
        self.assertEqual(calls, [])

    def test_the_answer_is_stripped(self):
        self.patch({"omarchy-menu-input", "omarchy-shell"},
                   {"omarchy-shell": (0, "ok\n"), "omarchy-menu-input": (0, " 42 \n")})
        self.assertEqual(backend_token._ask_password(), "42")


class FakeDevice:
    """A CtapHidDevice handle as the backend sees it: it is entered and left, nothing more."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class SerialisedDeviceAccess(unittest.TestCase):
    """One key, one CTAP channel, and one request per thread.

    Pinned bug: two ceremonies in flight each opened the device and sent their own CTAP INIT
    with a fresh nonce, which invalidates the other's channel. python-fido2 retried
    "CTAP channel busy, trying again..." and then raised ConnectionFailure("Wrong channel"), so
    the daemon answered 500 to both attempts — measured on a Google sign-in that retried while
    the first ceremony was still waiting for a touch. The injected-CTAP path is test-only; these
    drive the real open path with the device list and Ctap2 constructor faked.
    """

    def fake_hardware(self, ctap):
        import fido2.ctap2
        import fido2.hid
        listing = mock.patch.object(fido2.hid.CtapHidDevice, "list_devices",
                                    staticmethod(lambda: [FakeDevice()]))
        construction = mock.patch.object(fido2.ctap2, "Ctap2", lambda dev: ctap)
        listing.start()
        construction.start()
        self.addCleanup(listing.stop)
        self.addCleanup(construction.stop)

    def run_two_ceremonies(self, backend, inside):
        """Start a ceremony, wait until it is inside the device, then start a second one.

        ``inside`` is the event the fake CTAP sets, so the second ceremony is only started once
        the first really holds the key — otherwise the test could pass by never overlapping.
        """
        errors = []

        def ceremony():
            try:
                backend.authenticate_any("example.com", CLIENT_GET)
            except Exception as exc:                      # noqa: BLE001 - reported, not raised
                errors.append(exc)

        first = threading.Thread(target=ceremony)
        first.start()
        self.assertTrue(inside.wait(5), "the first ceremony never reached the device")
        second = threading.Thread(target=ceremony)
        second.start()
        first.join(10)
        second.join(10)
        self.assertFalse(first.is_alive() or second.is_alive(), "a ceremony never finished")
        return errors

    def test_two_ceremonies_never_overlap_on_the_device(self):
        live = {"now": 0, "peak": 0}
        inside = threading.Event()

        class SlowCtap(FakeCtap):
            def get_assertion(self, *args, **kwargs):
                live["now"] += 1
                live["peak"] = max(live["peak"], live["now"])
                inside.set()
                try:
                    time.sleep(0.1)
                    return super().get_assertion(*args, **kwargs)
                finally:
                    live["now"] -= 1

        self.fake_hardware(SlowCtap())
        errors = self.run_two_ceremonies(TokenBackend(), inside)
        self.assertEqual(errors, [])
        self.assertEqual(live["peak"], 1)

    def test_a_second_ceremony_says_busy_instead_of_breaking_the_first(self):
        release = threading.Event()
        inside = threading.Event()

        class StuckCtap(FakeCtap):
            def get_assertion(self, *args, **kwargs):
                inside.set()
                release.wait(10)
                return super().get_assertion(*args, **kwargs)

        self.fake_hardware(StuckCtap())
        backend = TokenBackend()
        errors = []
        with mock.patch.object(backend_token, "_BUSY_WAIT", 0.05):
            def first():
                try:
                    backend.authenticate_any("example.com", CLIENT_GET)
                except Exception as exc:                  # noqa: BLE001
                    errors.append(exc)

            thread = threading.Thread(target=first)
            thread.start()
            self.assertTrue(inside.wait(5))
            try:
                with self.assertRaises(TokenError) as caught:
                    backend.authenticate_any("example.com", CLIENT_GET)
            finally:
                release.set()
            thread.join(10)
        self.assertIn("busy", str(caught.exception))
        self.assertEqual(errors, [])


class ChannelRecovery(unittest.TestCase):
    """A CTAP channel taken elsewhere, or a device that renumbered: re-list and open once more.

    The recovery is deliberately confined to the open. A ceremony that already ran must not be
    repeated — make_credential writes a credential to the token, so a retry would make two.
    """

    def test_a_refused_channel_is_relisted_and_reopened(self):
        import fido2.ctap2
        import fido2.hid
        from fido2.hid import ConnectionFailure

        class RefusingDevice(FakeDevice):
            def __enter__(self):
                raise ConnectionFailure("Wrong channel")

        good = FakeCtap()
        listings = []
        order = [RefusingDevice(), FakeDevice()]

        def listing():
            listings.append(1)
            return [order[len(listings) - 1]]

        with mock.patch.object(fido2.hid.CtapHidDevice, "list_devices", staticmethod(listing)), \
             mock.patch.object(fido2.ctap2, "Ctap2", lambda dev: good):
            result = TokenBackend().authenticate_any("example.com", CLIENT_GET)
        self.assertTrue(result[1])
        self.assertEqual(len(listings), 2)

    def test_every_open_attempt_failing_names_the_key_and_asks_for_a_replug(self):
        import fido2.ctap2
        import fido2.hid
        from fido2.hid import ConnectionFailure

        class RefusingDevice(FakeDevice):
            def __enter__(self):
                raise ConnectionFailure("Wrong channel")

        listings = []

        def listing():
            listings.append(1)
            return [RefusingDevice()]

        with mock.patch.object(fido2.hid.CtapHidDevice, "list_devices", staticmethod(listing)), \
             mock.patch.object(fido2.ctap2, "Ctap2", lambda dev: FakeCtap()):
            with self.assertRaises(TokenError) as caught:
                TokenBackend().authenticate_any("example.com", CLIENT_GET)
        self.assertIn("unplug", str(caught.exception))
        self.assertEqual(len(listings), backend_token._OPEN_ATTEMPTS)

    def test_the_ceremony_is_not_retried_when_the_device_goes_mid_ceremony(self):
        import fido2.ctap2
        import fido2.hid
        from fido2.hid import ConnectionFailure

        class DroppingCtap(FakeCtap):
            def get_assertion(self, *args, **kwargs):
                raise ConnectionFailure("device gone")

        listings = []

        def listing():
            listings.append(1)
            return [FakeDevice()]

        with mock.patch.object(fido2.hid.CtapHidDevice, "list_devices", staticmethod(listing)), \
             mock.patch.object(fido2.ctap2, "Ctap2", lambda dev: DroppingCtap()):
            with self.assertRaises(ConnectionFailure):
                TokenBackend().authenticate_any("example.com", CLIENT_GET)
        self.assertEqual(len(listings), 1)

    def test_the_lock_is_released_when_the_ceremony_raises(self):
        import fido2.ctap2
        import fido2.hid
        from fido2.hid import ConnectionFailure

        class DroppingCtap(FakeCtap):
            def get_assertion(self, *args, **kwargs):
                raise ConnectionFailure("device gone")

        backend = TokenBackend()
        with mock.patch.object(fido2.hid.CtapHidDevice, "list_devices",
                               staticmethod(lambda: [FakeDevice()])), \
             mock.patch.object(fido2.ctap2, "Ctap2", lambda dev: DroppingCtap()):
            with self.assertRaises(ConnectionFailure):
                backend.authenticate_any("example.com", CLIENT_GET)
        self.assertTrue(backend_token._DEVICE_LOCK.acquire(timeout=0.5))
        backend_token._DEVICE_LOCK.release()


if __name__ == "__main__":
    unittest.main()
