// ==UserScript==
// @name         Omarchy passkey bridge
// @namespace    Maximilian-Maag.passkey-broker
// @description  Replaces navigator.credentials so passkeys work in qutebrowser via the local broker
// @match        *://*/*
// @run-at       document-start
// @grant        none
// ==/UserScript==
//
// This is the browser half of omarchy-passkey-broker. QtWebEngine advertises WebAuthn and
// then hangs forever — there is no authenticator behind it — so this script intercepts the
// ceremony the page would run and answers it from the local broker instead.
//
// It runs in the PAGE world on purpose: the override has to be the same `navigator.credentials`
// the page itself calls. (An isolated world would get a different navigator and the override
// would never be seen by the relying party.)
//
// CONFIG is rewritten by `bin/passkey-bridge-build` at daemon start, which is how the script
// learns the live port and the loopback token; the token file is 0600 so the page cannot read
// it any other way. An empty port means "no daemon" and the script disables itself.
(function () {
    'use strict';

    var CONFIG = {"port": 0, "token": "", "build": ""};
    // 'direct' when the page can reach the loopback origin, 'popup' when its policy refuses
    // that and the request has to be made from a document the daemon serves. Decided in
    // install(); exposed on the api so a failure can be told from the outside.
    var TRANSPORT = 'direct';

    // ── base64url (WebAuthn's transport encoding: no padding) ────────────────

    function b64uFromBuf(buf) {
        var bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        var s = '';
        for (var i = 0; i < bytes.length; i++) { s += String.fromCharCode(bytes[i]); }
        return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function bufFromB64u(str) {
        var s = String(str).replace(/-/g, '+').replace(/_/g, '/');
        while (s.length % 4) { s += '='; }
        var bin = atob(s);
        var out = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
        return out.buffer;
    }

    // ── the client's half of the ceremony ────────────────────────────────────
    //
    // The authenticator does NOT build clientDataJSON; the client does, and the authenticator
    // echoes it verbatim. The challenge is carried base64url exactly as the relying party sent
    // it, because the RP compares it against its own bytes.

    function clientDataJSON(type, challengeB64u, origin) {
        return JSON.stringify({type: type, challenge: challengeB64u, origin: origin});
    }

    function rpIdOf(pk) {
        if (pk && pk.rp && pk.rp.id) { return pk.rp.id; }
        return window.location.hostname;
    }

    // ── transport ────────────────────────────────────────────────────────────
    //
    // Plain XMLHttpRequest to the loopback broker. GM_xmlhttpRequest in qutebrowser is a thin
    // XHR wrapper, so using XHR directly is both simpler and what actually runs. 127.0.0.1 is
    // a "potentially trustworthy" origin, so an https page may reach it without a mixed-content
    // block.

    function brokerRequest(path, payload) {
        // A page whose policy refuses the loopback origin (decided at install) goes straight to
        // the transport that works, instead of spending a refused request first.
        if (TRANSPORT === 'popup') { return brokerRequestViaPopup(path, payload); }
        return new Promise(function (resolve, reject) {
            if (!CONFIG.port) { reject(new Error('passkey-broker not running')); return; }
            var xhr = new XMLHttpRequest();
            xhr.open('POST', 'http://127.0.0.1:' + CONFIG.port + path, true);
            xhr.setRequestHeader('Content-Type', 'application/json');
            xhr.setRequestHeader('X-Broker-Token', CONFIG.token || '');
            // A broker that accepts the TCP connection and then stalls (a wedged daemon, a
            // half-open socket) would otherwise never fire onload or onerror, and the
            // navigator.credentials promise the page awaits would hang the ceremony forever.
            // Bound the request and settle the promise when the bound is hit.
            xhr.timeout = CONFIG.timeout || 15000;
            xhr.ontimeout = function () { reject(new Error('broker timed out')); };
            xhr.onload = function () {
                var data;
                try { data = JSON.parse(xhr.responseText); }
                catch (e) { reject(new Error('broker: bad response')); return; }
                resolve(data);
            };
            // A CSP that forbids the loopback origin fails exactly like a daemon that is not
            // there — NetworkError with no detail — so the answer is to try the transport the
            // policy cannot block. Doing it on every failure keeps one code path whether the
            // decision came from the install-time probe or from a request that was refused
            // later (a policy that arrives with the document, a redirect to a stricter one).
            xhr.onerror = function () {
                brokerRequestViaPopup(path, payload).then(resolve, reject);
            };
            xhr.send(JSON.stringify(payload));
        });
    }

    // ── the popup transport ──────────────────────────────────────────────────
    //
    // GitHub, Stripe and others send `connect-src` without the loopback origin, so not one
    // byte of a page XHR can reach the broker — measured on github.com: the sync probe throws
    // NetworkError while the daemon is running. What the policy does not govern is a document
    // the page OPENS: navigating to 127.0.0.1 is allowed, and the daemon serves that document,
    // so the request is made from the daemon's own origin and handed back over postMessage.
    //
    // The broker token never rides in a URL. It goes to the popup over postMessage and from
    // there into the XHR header, on the popup's origin. A page that opens this window on its
    // own has no token to put in the request, so the daemon answers 403: the popup is a
    // transport, not a way around the token.

    function randomId() {
        var bytes = new Uint8Array(16), out = '', i;
        if (window.crypto && window.crypto.getRandomValues) {
            window.crypto.getRandomValues(bytes);
        } else {
            for (i = 0; i < bytes.length; i++) { bytes[i] = Math.floor(Math.random() * 256); }
        }
        for (i = 0; i < bytes.length; i++) { out += ('0' + bytes[i].toString(16)).slice(-2); }
        return out;
    }

    function ceremonyUrl() {
        return 'http://127.0.0.1:' + CONFIG.port + '/ceremony.html';
    }

    function brokerRequestViaPopup(path, payload) {
        return new Promise(function (resolve, reject) {
            var reqId = randomId(), win = null;
            try {
                win = window.open(ceremonyUrl(), 'passkey-broker-' + reqId,
                                  'width=420,height=180,menubar=no,toolbar=no,location=no,status=no');
            } catch (e) { win = null; }
            if (!win) {
                reject(new Error('passkey-broker: the browser blocked the sign-in window'));
                return;
            }
            var settled = false, ready = false;
            var timer = null, readyTimer = null;
            function finish(fn, value) {
                if (settled) { return; }
                settled = true;
                window.clearTimeout(timer);
                window.clearTimeout(readyTimer);
                window.removeEventListener('message', onMessage);
                try { win.close(); } catch (e) { /* the window may already be gone */ }
                fn(value);
            }
            // The ceremony window is a static page: if it has not said hello in a few seconds,
            // nothing is listening on that port, and waiting out the ceremony timeout would
            // leave a browser error page on screen for twenty seconds.
            readyTimer = window.setTimeout(function () {
                finish(reject, new Error('passkey-broker: not running (no answer from ' +
                                         ceremonyUrl() + ')'));
            }, 3000);
            timer = window.setTimeout(function () {
                finish(reject, new Error(ready
                    ? 'passkey-broker: the ceremony window never answered'
                    : 'passkey-broker: not running'));
            }, (CONFIG.timeout || 15000) + 8000);
            function onMessage(event) {
                if (event.source !== win) { return; }   // a neighbouring frame must not answer
                var data = event.data || {};
                if (data.t === 'ready' && !ready) {
                    ready = true;
                    window.clearTimeout(readyTimer);
                    win.postMessage({ t: 'request', reqId: reqId, path: path, payload: payload,
                                      token: CONFIG.token || '',
                                      timeout: CONFIG.timeout || 15000 }, '*');
                    return;
                }
                if (data.t === 'response' && data.reqId === reqId) {
                    finish(resolve, data.data || { ok: false, error: 'bad_response' });
                }
            }
            window.addEventListener('message', onMessage);
        });
    }

    // ── response shaping ─────────────────────────────────────────────────────
    //
    // The page expects real ArrayBuffers, not base64url strings, so every binary field is
    // converted back. A field left as a string makes the relying party's verification fail.

    function attachmentOf(backend) {
        // A token is a roaming authenticator; only the software backend is built into the
        // machine. Reporting 'platform' for a security key is a claim a relying party can check
        // against what it asked for, so it must follow the backend that actually signed.
        return backend === 'token' ? 'cross-platform' : 'platform';
    }

    function transportsOf(response, backend) {
        if (response.transports && response.transports.length) { return response.transports; }
        return backend === 'token' ? ['usb', 'nfc'] : ['internal'];
    }

    function toPublicKeyCredential(cred, backend) {
        var r = cred.response, transports = transportsOf(r, backend);
        return {
            id: cred.id,
            rawId: bufFromB64u(cred.rawId),
            type: cred.type || 'public-key',
            authenticatorAttachment: attachmentOf(backend),
            response: {
                clientDataJSON: bufFromB64u(r.clientDataJSON),
                attestationObject: bufFromB64u(r.attestationObject),
                getTransports: function () { return transports.slice(); },
                getPublicKey: function () { return null; },
                getPublicKeyAlgorithm: function () { return -7; },
                getAuthenticatorData: function () { return bufFromB64u(r.authenticatorData); }
            },
            getClientExtensionResults: function () { return {}; },
            // Real credentials carry toJSON(); a relying party that serialises a credential
            // before posting it calls this, and without it the call throws before a valid
            // assertion ever leaves the page (Discord's sign-in fails exactly this way).
            toJSON: function () {
                var out = {
                    id: cred.id,
                    rawId: cred.rawId,
                    type: cred.type || 'public-key',
                    authenticatorAttachment: attachmentOf(backend),
                    clientExtensionResults: {},
                    response: {clientDataJSON: r.clientDataJSON,
                               attestationObject: r.attestationObject,
                               transports: transports.slice()}
                };
                if (r.authenticatorData) { out.response.authenticatorData = r.authenticatorData; }
                return out;
            }
        };
    }

    function toAssertionCredential(cred, backend) {
        var r = cred.response, transports = transportsOf(r, backend);
        return {
            id: cred.id,
            rawId: bufFromB64u(cred.rawId),
            type: cred.type || 'public-key',
            authenticatorAttachment: attachmentOf(backend),
            response: {
                clientDataJSON: bufFromB64u(r.clientDataJSON),
                authenticatorData: bufFromB64u(r.authenticatorData),
                signature: bufFromB64u(r.signature),
                userHandle: r.userHandle ? bufFromB64u(r.userHandle) : null,
                getTransports: function () { return transports.slice(); }
            },
            getClientExtensionResults: function () { return {}; },
            toJSON: function () {
                return {
                    id: cred.id,
                    rawId: cred.rawId,
                    type: cred.type || 'public-key',
                    authenticatorAttachment: attachmentOf(backend),
                    clientExtensionResults: {},
                    response: {clientDataJSON: r.clientDataJSON,
                               authenticatorData: r.authenticatorData,
                               signature: r.signature,
                               userHandle: r.userHandle || null,
                               transports: transports.slice()}
                };
            }
        };
    }

    // ── the intercepted calls ────────────────────────────────────────────────
    //
    // Both calls go to the broker, and `get()` goes there even for a credential the broker
    // never created: an existing security key's private key lives on the token, and the broker
    // answers that case by letting the token sign (an allowList selects the credential, an
    // empty one returns the discoverable credential for the rpId). Nothing is stored locally.
    //
    // The earlier design deferred `get()` to the engine in that case, on the theory that the
    // engine would "drive the token itself". It does not: qutebrowser 3.7 ships no WebAuthn at
    // all — the UX request QtWebEngine raises is not even bound in PyQt6, so a native ceremony
    // never settles. Measured on a loopback probe page: `create()` called, then nothing, 168 s
    // later still pending, past its own 120 s timeout. Deferring therefore meant a silent hang
    // instead of a sign-in, which is worse than a clear failure.

    function create(options) {
        return Promise.resolve().then(function () {
            var pk = options && options.publicKey;
            if (!pk) { throw new DOMException('publicKey required', 'NotSupportedError'); }
            var cd = clientDataJSON('webauthn.create', b64uFromBuf(pk.challenge),
                                    window.location.origin);
            // NO `backend` field on purpose: the daemon picks the best available one — a
            // security key when attached, else the software key. Pinning 'software' here sent
            // EVERY browser ceremony to the fingerprint-gated backend, which a machine whose
            // sensor the owner cannot use can never satisfy, so passkeys failed with a key
            // plugged in and nothing to do with the key.
            return brokerRequest('/register', {
                rp_id: rpIdOf(pk),
                client_data: b64uFromBuf(new TextEncoder().encode(cd)),
                user_handle: pk.user && pk.user.id ? b64uFromBuf(pk.user.id) : '',
                verify: true
            });
        }).then(function (res) {
            if (!res.ok) { throw new DOMException('passkey-broker: ' + res.error, 'NotAllowedError'); }
            return toPublicKeyCredential(res.credential, res.backend);
        });
    }

    function get(options) {
        return Promise.resolve().then(function () {
            var pk = options && options.publicKey;
            if (!pk) { throw new DOMException('publicKey required', 'NotSupportedError'); }
            var cd = clientDataJSON('webauthn.get', b64uFromBuf(pk.challenge),
                                    window.location.origin);
            var allow = (pk.allowCredentials || []).map(function (c) { return b64uFromBuf(c.id); });
            return brokerRequest('/authenticate', {
                rp_id: pk.rpId || window.location.hostname,
                client_data: b64uFromBuf(new TextEncoder().encode(cd)),
                allow_ids: allow.length ? allow : null,
                verify: true
            });
        }).then(function (res) {
            if (!res.ok) {
                // `no_credential` here means neither the store nor the token holds anything for
                // this site — say so, rather than handing a ceremony to an engine that cannot
                // answer it and leaving the page waiting forever.
                throw new DOMException('passkey-broker: ' + res.error +
                                       (res.detail ? ' — ' + res.detail : ''), 'NotAllowedError');
            }
            return toAssertionCredential(res.credential, res.backend);
        });
    }

    // ── installation ─────────────────────────────────────────────────────────

    function swapMethod(obj, name, impl) {
        // Replace a native method on the object that OWNS it (a prototype, or the PublicKeyCredential
        // constructor for its statics) with a Proxy over the original. Two properties matter:
        //   * the replacement lives where the engine's own method lived, so a page sees no own
        //     property on navigator and no descriptor where none was before;
        //   * a Proxy keeps the original's `name`/`length` and still stringifies as
        //     "[native code]", so Function.prototype.toString gives nothing away.
        // A plain JS function fails both checks, and a page that makes them refuses the sign-in
        // outright ("This browser or app may not be secure"). Calls land in `impl`.
        try {
            var desc = Object.getOwnPropertyDescriptor(obj, name);
            if (!desc || typeof desc.value !== "function") { return false; }
            var original = desc.value;
            Object.defineProperty(obj, name, {
                configurable: true,
                enumerable: desc.enumerable,
                writable: desc.writable,
                value: new Proxy(original, {
                    apply: function (target, thisArg, args) {
                        return impl.apply(thisArg, args);
                    }
                })
            });
            return true;
        } catch (e) { return false; }
    }

    function installPublicKeyCredentialStatics() {
        var PKC = window.PublicKeyCredential;
        if (!PKC) { return; }
        // Without this the page concludes "no platform authenticator" and never offers the
        // passkey path at all. It is only set when the daemon can actually answer (see
        // install): claiming a platform authenticator we cannot serve steers a sign-in page
        // into a passkey ceremony that then fails.
        swapMethod(PKC, "isUserVerifyingPlatformAuthenticatorAvailable",
                   function () { return Promise.resolve(true); });
        swapMethod(PKC, "isConditionalMediationAvailable",
                   function () { return Promise.resolve(false); });
    }

    function credentialsLookNative() {
        var creds = window.navigator && window.navigator.credentials;
        return !!(creds && typeof creds.create === "function" && typeof creds.get === "function");
    }

    function probeHealthy() {
        // A synchronous localhost probe, so install() can know whether to advertise. Sync XHR
        // is deprecated but this is a single loopback call at document-start; a failure to
        // probe is treated as "not healthy".
        if (!CONFIG.port) { return false; }
        try {
            var xhr = new XMLHttpRequest();
            xhr.open("GET", "http://127.0.0.1:" + CONFIG.port + "/health", false);
            xhr.send(null);
            return xhr.status === 200;
        } catch (e) { return false; }
    }

    function hostMatches(host, entry) {
        // Mirrors the daemon's own matching (broker.has_credential_for / SitesPolicy.is_blocked):
        // exact host, or any parent domain of it.
        return !!entry && (host === entry || host.slice(-(entry.length + 1)) === '.' + entry);
    }

    function siteFlagsLocal() {
        // The daemon's answer, computed from the lists bridge_build baked into CONFIG, with no
        // page request at all. A strict Content-Security-Policy blocks a page fetch to the
        // loopback origin, and the blocked ask was indistinguishable from "nothing stored here",
        // so the ceremony silently went back to an engine that cannot complete it.
        // Returns null when the build carries no lists, so an older script still probes.
        var host = '';
        try { host = (window.location && window.location.hostname) || ''; } catch (e) { return null; }
        if (!host) { return null; }
        var blocked = CONFIG.blocked, has = CONFIG.has;
        if (!blocked || !has) { return null; }
        var install = !blocked.some(function (b) { return hostMatches(host, b); });
        var found = has.some(function (r) { return hostMatches(host, r); });
        return { has: found, install: install };
    }

    function daemonReachable() {
        // Only a page that can ACTUALLY reach the daemon may have its WebAuthn patched, and only
        // the page's own probe can answer that. The baked lists were allowed to stand in for it,
        // on the reasoning that a strict Content-Security-Policy refuses the probe while the
        // daemon is up — but that is exactly backwards: on such a site the loopback origin is
        // unreachable whether the daemon is alive or not, so no ceremony can ever complete there.
        // Patching anyway turned every attempt into "broker unreachable" and swallowed the one
        // path that could still work — the engine driving a real security key. Stripe's
        // `connect-src` (no loopback) is the case that proved it.
        return probeHealthy();
    }

    function siteFlags() {
        // {has, install} for THIS page's site, or null when it cannot be determined. A
        // synchronous loopback GET (a simple request, so no preflight — a sync XHR cannot do
        // one, and the token would require a custom header). Answered by the daemon's
        // Origin-scoped /has route:
        //
        //   install - may the bridge touch WebAuthn here AT ALL? False on a host whose sign-in
        //             refuses an overridden API (Google), where the override costs the login.
        //   has     - is there a credential for this site?
        //
        // install is deliberately a property of the HOST and not of the store: a site we hold
        // nothing for is exactly where a NEW passkey gets registered, so "no credential" must
        // never switch the bridge off. (Gating installation on `has` made registration
        // impossible — the bridge was off on precisely the sites that needed it.)
        if (!CONFIG.port) { return null; }
        var local = siteFlagsLocal();
        if (local) { return local; }
        var host = "";
        try { host = (window.location && window.location.hostname) || ""; } catch (e) { return null; }
        if (!host) { return null; }
        try {
            var xhr = new XMLHttpRequest();
            xhr.open("GET", "http://127.0.0.1:" + CONFIG.port + "/has?host=" +
                            encodeURIComponent(host), false);
            xhr.send(null);
            if (xhr.status !== 200) { return null; }
            var data = JSON.parse(xhr.responseText);
            return {has: data.has === true, install: data.install === true};
        } catch (e) { return null; }
    }

    function install(cfg) {
        if (cfg) { CONFIG = cfg; }
        if (!CONFIG.port || !window.navigator) { return false; }
        if (!window.PublicKeyCredential) { return false; }
        if (!credentialsLookNative()) { return false; }
        // Leave the page EXACTLY as found where the daemon says the bridge may not operate.
        var flags = siteFlags();
        if (!flags || !flags.install) { return false; }
        // Whether the page can reach the daemon DIRECTLY is settled once, here: the sync probe
        // is the cheapest honest test of it. Where the probe is refused (a `connect-src` that
        // does not name the loopback origin — github.com, stripe.com) the bridge still installs
        // and every request goes through the popup transport instead, which the policy does not
        // govern. Leaving such a page native is not an option: qutebrowser 3.7 has no WebAuthn
        // of its own, so a native ceremony never settles and the page waits in silence.
        TRANSPORT = daemonReachable() ? 'direct' : 'popup';
        installPublicKeyCredentialStatics();
        // Patch CredentialsContainer.prototype, NOT the navigator instance: an own property on
        // navigator.credentials is the tell that gets a sign-in refused. Combined with the Proxy
        // in swapMethod, the page cannot tell the bridge is there.
        var creds = window.navigator.credentials;
        var proto = Object.getPrototypeOf(creds);
        // Nothing of the engine's own is captured here: there is no native assertion path to
        // defer to in this browser (see above).
        var okCreate = swapMethod(proto, "create", create);
        var okGet = swapMethod(proto, "get", get);
        return okCreate && okGet;
    }

    // NOT CONFIG: this object is published on window, in the page's own world (@grant none),
    // and CONFIG carries the daemon token. Any site could read it and then list or delete the
    // user's passkeys over the loopback port. The config stays in this closure.
    var api = {
        b64uFromBuf: b64uFromBuf,
        bufFromB64u: bufFromB64u,
        clientDataJSON: clientDataJSON,
        rpIdOf: rpIdOf,
        toPublicKeyCredential: toPublicKeyCredential,
        toAssertionCredential: toAssertionCredential,
        create: create,
        get: get,
        install: install,
        transport: function () { return TRANSPORT; },
        // brokerRequest/brokerRequestViaPopup are deliberately NOT here: they attach the
        // broker token to whatever path they are handed, and this object is published to the
        // page (issue #26). The ceremony code above calls them from this closure.
        ceremonyUrl: ceremonyUrl,
        probeHealthy: probeHealthy,
        daemonReachable: daemonReachable,
        hostMatches: hostMatches,
        siteFlags: siteFlags,
        siteFlagsLocal: siteFlagsLocal,
        credentialsLookNative: credentialsLookNative
    };
    if (typeof window !== 'undefined') {
        window.__passkeyBridge = api;
        if (CONFIG.port) { install(CONFIG); }
    }
    if (typeof module !== 'undefined' && module.exports) {
        // Node only (the test harness): the rendered config is inspectable there, and there is
        // no page to expose it to. A browser has no `module`.
        api.CONFIG = CONFIG;
        api.brokerRequest = brokerRequest;
        api.brokerRequestViaPopup = brokerRequestViaPopup;
        module.exports = api;
    }
})();
