// Unit tests for the browser bridge userscript.
//
// The script runs in a page, so the only honest way to test it in node is to give it a page: a
// fake window/navigator and a fake XMLHttpRequest, injected into a `node:vm` sandbox. That
// exercises the real source — base64url round-trips, the clientDataJSON it builds, the broker
// payloads it sends, and the ArrayBuffer-shaped credentials it returns — without a browser.
//
// Run: node --test tests/js/bridge.test.js
'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(
    path.join(__dirname, '..', '..', 'userscripts', 'qute-passkey.js'), 'utf8');

// A page stand-in plus a request handler the test controls. `config === null` loads the source
// EXACTLY as it ships (with its placeholder CONFIG), which is what the default-config test wants.
// `native: false` simulates a page that has deliberately removed WebAuthn.
function loadBridge(config, handler, opts) {
    opts = opts || {};
    const requests = [];
    // A native navigator.credentials. create/get live on the PROTOTYPE, exactly as
    // CredentialsContainer does in the engine: the bridge patches the prototype, never the
    // navigator instance, because an own property on navigator is the tell a sign-in refuses.
    const CredentialsProto = {
        create: function nativeCreate() { return Promise.reject(new Error('native create')); },
        get: function nativeGet() { return Promise.reject(new Error('native get')); }
    };
    const nativeCreds = opts.native === false ? {} : Object.create(CredentialsProto);
    // navigator.credentials is a PROTOTYPE getter in the engine, so the fake must not put it on
    // the navigator object itself - the tests assert nothing lands there as an own property.
    const navigatorObj = Object.create({ credentials: nativeCreds });

    class FakeXHR {
        constructor() { this.headers = {}; this.responseText = ''; this.status = 0; this.timeout = 0; }
        open(method, url, async) { this.method = method; this.url = url; this.async = async; }
        setRequestHeader(name, value) { this.headers[name] = value; }
        send(body) {
            const req = { method: this.method, url: this.url, async: this.async,
                          headers: this.headers, body: body ? JSON.parse(body) : null };
            requests.push(req);
            // `opts.stall` models a broker that accepts the connection and then goes silent: the
            // request never completes. The only way the promise settles is if the caller armed a
            // timeout, so fire ontimeout when one was set (and do nothing if it was not — the
            // test then sees a hang and fails, which is the bug being pinned).
            if (opts.stall) {
                if (this.timeout > 0 && this.ontimeout) { this.ontimeout(); }
                return;
            }
            // install() now asks /has before touching WebAuthn: only a site the broker holds a
            // credential for may be overridden. `opts.has === false` simulates "nothing to serve
            // here" (which must leave the page's WebAuthn completely alone).
            // A page under a strict Content-Security-Policy cannot reach the loopback origin at
            // all: `opts.csp` makes every page request fail the way the browser would.
            if (opts.csp) {
                this.status = 0;
                this.responseText = '';
                if (this.onerror) { this.onerror(new Error('blocked by CSP')); }
                return;
            }
            if (String(this.url).includes('/has')) {
                this.status = 200;
                this.responseText = JSON.stringify({ ok: true,
                                                     has: opts.has !== false,
                                                     install: opts.install !== false });
                return;
            }
            const reply = handler(req);
            this.status = reply.status || 200;
            this.responseText = JSON.stringify(reply.body);
            if (this.onload) { this.onload(); }
            if (this.status !== 200 && this.onerror) { this.onerror(new Error('http ' + this.status)); }
        }
    }

    // The popup transport: window.open returns a stand-in for the ceremony window, and the
    // message bus lets a test play both sides of the postMessage handshake.
    const popups = [];
    const listeners = [];
    class FakePopup {
        constructor(url, name, features) {
            this.url = url; this.name = name; this.features = features;
            this.sent = []; this.closed = false;
        }
        postMessage(message) { this.sent.push(message); }
        close() { this.closed = true; }
    }
    function deliver(source, data) {
        for (const fn of listeners.slice()) { fn({ source, data }); }
    }

    const windowObj = {
        location: { origin: 'https://' + (opts.host || 'example.com'),
                    hostname: opts.host || 'example.com' },
        open: function (url, name, features) {
            if (opts.popupBlocked) { return null; }
            const popup = new FakePopup(url, name, features);
            popups.push(popup);
            return popup;
        },
        addEventListener: function (type, fn) { if (type === 'message') { listeners.push(fn); } },
        removeEventListener: function (type, fn) {
            if (type !== 'message') { return; }
            const at = listeners.indexOf(fn);
            if (at >= 0) { listeners.splice(at, 1); }
        },
        // Timers are node's own, unref'd: a test that leaves a deadline pending must not hold
        // the runner open for the three seconds the ceremony window gets to say hello.
        setTimeout: function (fn, ms) { const t = setTimeout(fn, ms); if (t.unref) { t.unref(); } return t; },
        clearTimeout: function (t) { clearTimeout(t); },
        PublicKeyCredential: opts.noPublicKeyCredential ? undefined
            // The statics are own function properties of the constructor, as the engine has them;
            // the bridge swaps them in place (Proxy-wrapped, so they still look native).
            : Object.assign(function () {}, {
                isUserVerifyingPlatformAuthenticatorAvailable: function () { return Promise.resolve(false); },
                isConditionalMediationAvailable: function () { return Promise.resolve(false); }
            }),
        XMLHttpRequest: FakeXHR
    };
    Object.defineProperty(windowObj, 'navigator', {
        value: navigatorObj, writable: true, configurable: true
    });

    const sandbox = {
        window: windowObj,
        navigator: navigatorObj,
        XMLHttpRequest: FakeXHR,
        btoa, atob, TextEncoder, DOMException, console,
        Promise, Object, JSON, String, Uint8Array, ArrayBuffer, Error
    };
    vm.createContext(sandbox);
    // The source reads CONFIG from its own literal; to inject a config we rewrite that one
    // line, exactly as bin/bridge_build.py does in production. config === null keeps it as-is.
    const source = config === null
        ? SOURCE
        : SOURCE.replace(/var CONFIG = \{.*?\};/, 'var CONFIG = ' + JSON.stringify(config) + ';');
    vm.runInContext(source, sandbox, { filename: 'qute-passkey.js' });
    // install() runs at load and may probe /health; keep those out of the per-test assertions.
    const initial = requests.slice();
    requests.length = 0;
    return { bridge: sandbox.window.__passkeyBridge, requests, initial, popups, deliver,
             navigator: sandbox.window.navigator, window: sandbox.window };
}

const CFG = { port: 12345, token: 'tok', build: 'b1' };

// Objects created inside the vm carry that realm's prototypes, so assert.deepStrictEqual
// (which compares prototypes) cannot be used across the boundary. Normalise first.
function plain(value) { return JSON.parse(JSON.stringify(value)); }

function b64uOf(api, text) {
    return api.b64uFromBuf(new TextEncoder().encode(text));
}

test('base64url round-trips and strips padding', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    const raw = new Uint8Array([0, 1, 250, 251, 252, 253, 254, 255]);
    const encoded = bridge.b64uFromBuf(raw);
    assert.ok(!encoded.includes('='), 'no padding');
    assert.ok(!encoded.includes('+') && !encoded.includes('/'), 'url-safe alphabet');
    assert.deepEqual(Array.from(new Uint8Array(bridge.bufFromB64u(encoded))), Array.from(raw));
});

test('clientDataJSON has type, challenge and origin', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    const parsed = JSON.parse(bridge.clientDataJSON('webauthn.create', 'Y2hhbA', 'https://x'));
    assert.deepStrictEqual(parsed,
        { type: 'webauthn.create', challenge: 'Y2hhbA', origin: 'https://x' });
});

test('rpIdOf prefers rp.id then falls back to hostname', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    assert.strictEqual(bridge.rpIdOf({ rp: { id: 'a.example' } }), 'a.example');
    assert.strictEqual(bridge.rpIdOf({}), 'example.com');
});

test('registration credential carries ArrayBuffers, not strings', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    const cred = bridge.toPublicKeyCredential({
        id: 'abc', rawId: 'abc', type: 'public-key',
        response: { clientDataJSON: 'Y2hhbA', attestationObject: 'YXR0', transports: ['usb'] }
    });
    assert.strictEqual(cred.id, 'abc');
    assert.strictEqual(cred.rawId.byteLength, bridge.bufFromB64u('abc').byteLength);
    assert.strictEqual(cred.response.clientDataJSON.byteLength,
                       bridge.bufFromB64u('Y2hhbA').byteLength);
    assert.deepStrictEqual(plain(cred.response.getTransports()), ['usb']);
    assert.deepStrictEqual(plain(cred.getClientExtensionResults()), {});
    assert.strictEqual(cred.authenticatorAttachment, 'platform');
});

test('assertion credential exposes userHandle and nulls it when absent', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    const withHandle = bridge.toAssertionCredential({
        id: 'aWQ', rawId: 'aWQ', type: 'public-key',
        response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg', userHandle: 'dQ' }
    });
    assert.strictEqual(withHandle.response.userHandle.byteLength,
                       bridge.bufFromB64u('dQ').byteLength);
    const withoutHandle = bridge.toAssertionCredential({
        id: 'aWQ', rawId: 'aWQ', type: 'public-key',
        response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' }
    });
    assert.strictEqual(withoutHandle.response.userHandle, null);
});

test('create() posts the right payload and returns a credential', async () => {
    const { bridge, requests } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'Y2Q', attestationObject: 'YXR0' } } }
    }));
    const challenge = new Uint8Array([1, 2, 3, 4]);
    const cred = await bridge.create({ publicKey: {
        challenge, rp: { id: 'example.com' }, user: { id: new Uint8Array([9, 9]) } } });

    assert.strictEqual(requests.length, 1);
    const req = requests[0];
    assert.strictEqual(req.url, 'http://127.0.0.1:' + CFG.port + '/register');
    assert.strictEqual(req.async, true);
    assert.strictEqual(req.headers['X-Broker-Token'], 'tok');
    assert.strictEqual(req.body.rp_id, 'example.com');
    assert.strictEqual(req.body.verify, true);
    // NO `backend` field: the daemon chooses (a security key when attached, else the software
    // key). Sending 'software' here forced every browser ceremony through the fingerprint gate,
    // which a machine whose sensor cannot be used can never satisfy.
    assert.strictEqual('backend' in req.body, false);
    // user_handle is base64url of the raw user id
    assert.strictEqual(req.body.user_handle, bridge.b64uFromBuf(new Uint8Array([9, 9])));
    // client_data decodes to a clientDataJSON of type webauthn.create for this origin
    const cd = JSON.parse(new TextDecoder().decode(bridge.bufFromB64u(req.body.client_data)));
    assert.strictEqual(cd.type, 'webauthn.create');
    assert.strictEqual(cd.origin, 'https://example.com');
    assert.strictEqual(cd.challenge, bridge.b64uFromBuf(challenge));

    assert.strictEqual(cred.id, 'cid');
    assert.strictEqual(cred.rawId.byteLength, bridge.bufFromB64u('cid').byteLength);
});

test('create() throws NotAllowedError when the broker refuses', async () => {
    const { bridge } = loadBridge(CFG, () => ({ body: { ok: false, error: 'declined' } }));
    await assert.rejects(
        () => bridge.create({ publicKey: { challenge: new Uint8Array([1]),
                                           rp: { id: 'example.com' } } }),
        (e) => e.name === 'NotAllowedError');
});

test('create() rejects without publicKey', async () => {
    const { bridge } = loadBridge(CFG, () => ({ body: {} }));
    await assert.rejects(() => bridge.create({}),
                         (e) => e.name === 'NotSupportedError');
});

test('get() maps allowCredentials to allow_ids and falls back to hostname', async () => {
    const { bridge, requests } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'Y2Q', authenticatorData: 'YWQ', signature: 'c2ln' } } }
    }));
    const cred = await bridge.get({ publicKey: {
        challenge: new Uint8Array([7]),
        allowCredentials: [{ id: new Uint8Array([1, 1]), type: 'public-key' }] } });
    const req = requests[0];
    assert.match(req.url, /\/authenticate$/);
    assert.strictEqual(req.body.rp_id, 'example.com');            // fallback
    assert.deepStrictEqual(req.body.allow_ids, [bridge.b64uFromBuf(new Uint8Array([1, 1]))]);
    assert.strictEqual(cred.response.authenticatorData.byteLength,
                       bridge.bufFromB64u('YWQ').byteLength);
});

test('get() sends null allow_ids when the page allows any credential', async () => {
    const { bridge, requests } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'eA', rawId: 'eA', type: 'public-key',
            response: { clientDataJSON: 'YQ', authenticatorData: 'Yg', signature: 'Yw' } } }
    }));
    await bridge.get({ publicKey: { challenge: new Uint8Array([1]), rpId: 'rp.example' } });
    assert.strictEqual(requests[0].body.allow_ids, null);
    assert.strictEqual(requests[0].body.rp_id, 'rp.example');
});

test('brokerRequest rejects when no daemon is configured', async () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    await assert.rejects(
        () => bridge.create({ publicKey: { challenge: new Uint8Array([1]), rp: { id: 'x' } } }),
        /not running/);
});

test('brokerRequest settles when the broker accepts the connection then stalls', async () => {
    // A wedged broker: the connection opens but no response ever arrives. Without a timeout the
    // page's navigator.credentials promise never settles and the ceremony hangs forever.
    const { bridge } = loadBridge(CFG, () => ({}), { stall: true });
    const settled = await Promise.race([
        bridge.create({ publicKey: { challenge: new Uint8Array([1]), rp: { id: 'example.com' } } })
            .then(() => 'resolved', (e) => 'rejected: ' + e.message),
        new Promise((r) => setTimeout(() => r('hung'), 1000))
    ]);
    assert.match(settled, /^rejected: broker timed out/);
});

test('install() overrides navigator.credentials and the platform-authenticator probe', () => {
    const { navigator } = loadBridge(CFG, () => ({}));
    assert.strictEqual(typeof navigator.credentials.create, 'function');
    assert.strictEqual(typeof navigator.credentials.get, 'function');
    // the statics were installed on the sandbox's PublicKeyCredential
    const { bridge } = loadBridge(CFG, () => ({}));
    assert.strictEqual(typeof bridge.install, 'function');
});

test('install() returns false without a port', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    assert.strictEqual(bridge.install(), false);
});

test('a page calling navigator.credentials.create is intercepted', async () => {
    const { navigator } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'Y2Q', attestationObject: 'YXR0' } } }
    }));
    const cred = await navigator.credentials.create({ publicKey: {
        challenge: new Uint8Array([1, 2]), rp: { id: 'example.com' } } });
    assert.strictEqual(cred.id, 'cid');
});

test('a credential without a type falls back to public-key', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    const cred = bridge.toPublicKeyCredential({
        id: 'aWQ', rawId: 'aWQ',
        response: { clientDataJSON: 'eA', attestationObject: 'eg' } });
    assert.strictEqual(cred.type, 'public-key');
    const assertion = bridge.toAssertionCredential({
        id: 'aWQ', rawId: 'aWQ',
        response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } });
    assert.strictEqual(assertion.type, 'public-key');
});

test('the shipped default config has port 0 and disables the bridge', () => {
    const { bridge } = loadBridge(null, () => ({}));    // source exactly as shipped
    assert.strictEqual(bridge.install(), false);        // no port -> refuses to install
});

test('the page-visible object does not carry the daemon token', () => {
    // The bridge runs in the page's own world (@grant none), so anything on
    // window.__passkeyBridge is readable by the site. CONFIG holds the loopback token;
    // exposing it let any page list and delete the user's passkeys (issue #26).
    const { bridge, window } = loadBridge(CFG, () => ({}));
    assert.strictEqual(Object.prototype.hasOwnProperty.call(bridge, 'CONFIG'), false);
    assert.strictEqual(bridge.CONFIG, undefined);
    assert.strictEqual(JSON.stringify(Object.keys(bridge)).includes(CFG.token), false);
    // The raw request helper (which attaches the token) is not exported either, and the
    // bridge still installs: it needs the config, the page does not.
    assert.strictEqual(bridge.brokerRequest, undefined);
    assert.strictEqual(bridge.install(), true);
});

test('the platform-authenticator probes are answered', async () => {
    const { window } = loadBridge(CFG, () => ({}));
    assert.strictEqual(await window.PublicKeyCredential
        .isUserVerifyingPlatformAuthenticatorAvailable(), true);
    assert.strictEqual(await window.PublicKeyCredential
        .isConditionalMediationAvailable(), false);
});

// ── fail-safe behaviour: the bridge must not break a page it cannot serve ────────────────

test('install() backs off when PublicKeyCredential was deliberately removed', () => {
    // this is the Google/Microsoft sign-in compat shim: it deletes WebAuthn so the page offers
    // a password. Re-installing it turns a working sign-in into "Couldn't sign you in".
    const { bridge, navigator } = loadBridge(CFG, () => ({}), { noPublicKeyCredential: true });
    assert.strictEqual(bridge.install(), false);
    assert.strictEqual(navigator.credentials.create.name, 'nativeCreate');
    assert.strictEqual(navigator.credentials.get.name, 'nativeGet');
});

test('install() backs off when navigator.credentials cannot do create/get', () => {
    const { bridge, navigator } = loadBridge(CFG, () => ({}), { native: false });
    assert.strictEqual(bridge.install(), false);
    assert.strictEqual(navigator.credentials.create, undefined);
});

test('a baked-in port is enough to claim the platform authenticator, a refused probe is not fatal', () => {
    // The engine ships these statics resolving false, and claiming a platform authenticator the
    // broker cannot serve steers a sign-in into a ceremony that fails. What changed: the direct
    // probe failing no longer means "cannot serve" — on a page whose policy refuses the loopback
    // origin it means "serve it through the popup" — so the honest criterion is whether a daemon
    // was listening when this script was rendered. `bin/bridge_build.py` writes port 0 otherwise,
    // and install() returns false for port 0.
    const { window } = loadBridge(CFG, (req) => req.url.endsWith('/health')
        ? { status: 500, body: { ok: false } } : { body: {} });
    return window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
        .then((v) => assert.strictEqual(v, true, 'a rendered port means a daemon was there'));
});

test('no rendered port claims nothing', () => {
    const { window } = loadBridge({ port: 0, token: '', build: '' }, () => ({}));
    return window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
        .then((v) => assert.strictEqual(v, false));
});

test('probeHealthy is false without a configured port', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    assert.strictEqual(bridge.probeHealthy(), false);
});

test('probeHealthy is true when /health answers 200', () => {
    const { bridge } = loadBridge(CFG, () => ({ body: { ok: true } }));
    assert.strictEqual(bridge.probeHealthy(), true);
});

// ── the site gate: the fix for "Couldn't sign you in" ──────────────────────────────────────
// Overriding navigator.credentials makes Google's sign-in treat the browser as tampered and
// refuse the login. So the daemon tells the bridge whether a host may be touched at all, and the
// override itself is installed where the engine's own method lives (CredentialsContainer.prototype)
// behind a Proxy, so a page cannot see it. Passkeys need this: QtWebEngine cannot reach a
// cross-platform key on its own (measured: the ceremony simply hangs with no dialog).
test('install() leaves WebAuthn untouched where the daemon says install:false', () => {
    const { bridge, navigator, window } = loadBridge(CFG, () => ({}), { install: false });
    assert.strictEqual(bridge.install(), false);
    assert.strictEqual(navigator.credentials.create.name, 'nativeCreate',
                       'create must stay native');
    assert.strictEqual(navigator.credentials.get.name, 'nativeGet', 'get must stay native');
    assert.strictEqual(Object.getPrototypeOf(navigator.credentials).create.name, 'nativeCreate',
                       'the prototype must be untouched too');
    return window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
        .then((v) => assert.strictEqual(v, false, 'and no platform-authenticator claim either'));
});

test('install() proceeds on a site with NO credential, so registration works', () => {
    const { bridge, navigator } = loadBridge(CFG, () => ({}), { has: false, install: true });
    const before = navigator.credentials.create;
    const nameBefore = before.name;
    const lengthBefore = before.length;
    assert.strictEqual(bridge.install(), true,
                       'a site we hold nothing for is where a new passkey gets registered');
    assert.strictEqual(Object.prototype.hasOwnProperty.call(navigator, 'credentials'), false,
                       'nothing may be added as an own property on navigator');
    // A Proxy preserves name/length, so the replacement is shaped like the method it replaced.
    // (In the engine the target is native, so it also still reports "[native code]".)
    assert.strictEqual(navigator.credentials.create.name, nameBefore);
    assert.strictEqual(navigator.credentials.create.length, lengthBefore);
});

test('install() proceeds when the broker holds a credential for the site', () => {
    const { bridge, navigator } = loadBridge(CFG, () => ({}), { has: true, install: true });
    const nameBefore = navigator.credentials.get.name;
    const lengthBefore = navigator.credentials.get.length;
    assert.strictEqual(bridge.install(), true);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(navigator, 'credentials'), false,
                       'the override lives on the prototype, never on navigator');
    assert.strictEqual(navigator.credentials.get.name, nameBefore);
    assert.strictEqual(navigator.credentials.get.length, lengthBefore);
});

test('siteFlags asks /has for the page host, synchronously', () => {
    const { bridge, requests } = loadBridge(CFG, () => ({}), { has: true, install: true });
    assert.deepStrictEqual(plain(bridge.siteFlags()), { has: true, install: true });
    const asked = requests.filter((r) => r.url.includes('/has'));
    assert.strictEqual(asked.length, 1);
    assert.ok(asked[0].url.includes('host=example.com'), asked[0].url);
    assert.strictEqual(asked[0].async, false, 'install() needs the answer immediately');
});

test('siteFlags is null without a configured port', () => {
    const { bridge } = loadBridge({ port: 0, token: '' }, () => ({}));
    assert.strictEqual(bridge.siteFlags(), null);
});

test('install() reports the native credentials check', () => {
    const native = loadBridge(CFG, () => ({}));
    assert.strictEqual(native.bridge.credentialsLookNative(), true);
    const stripped = loadBridge(CFG, () => ({}), { native: false });
    assert.strictEqual(stripped.bridge.credentialsLookNative(), false);
});

// ── every get() reaches the BROKER ───────────────────────────────────────────────────────────
// qutebrowser 3.7 ships no WebAuthn of its own: PyQt6 QWebEnginePage has no webAuthUxRequest, so
// a native ceremony never settles (measured: a loopback create() hung for 168 s, past its own
// timeout). Deferring get() to the engine therefore meant a silent hang instead of a sign-in.
// Every get() must reach the broker, and the broker asks the token even when the local store
// holds nothing for the site.

test('get() reaches the broker even when the local store holds no credential for the host', async () => {
    const { navigator, requests } = loadBridge(CFG, () => ({
        body: { ok: false, error: 'no_credential' }
    }), { has: false, install: true });
    await assert.rejects(
        () => navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1]) } }),
        /passkey-broker: no_credential/);
    assert.strictEqual(requests.filter((r) => r.url.includes('/authenticate')).length, 1,
                       'the broker must be asked so it can let the token sign');
});

test('get() uses the broker when the broker holds a credential for the host', async () => {
    const { navigator, requests } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } } }
    }), { has: true, install: true });
    const cred = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1]) } });
    assert.strictEqual(cred.id, 'cid');
    assert.strictEqual(requests.filter((r) => r.url.endsWith('/authenticate')).length, 1);
});

test('create() still registers through the broker on a site with no credential', async () => {
    const { navigator, requests } = loadBridge(CFG, () => ({
        body: { ok: true, credential: {
            id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'eA', attestationObject: 'eg' } } }
    }), { has: false, install: true });
    const cred = await navigator.credentials.create({ publicKey: {
        challenge: new Uint8Array([1]), rp: { id: 'example.com' } } });
    assert.strictEqual(cred.id, 'cid');
    assert.strictEqual(requests.filter((r) => r.url.endsWith('/register')).length, 1,
                       'registration must still go to the broker (that is how a new passkey is made)');
});

// A page that registers a passkey and then signs in WITHOUT a reload: the broker now holds a
// credential for this host, so get() must reach the broker — deferring to the native engine
// (which has no authenticator) would hang the very sign-in the bridge exists to serve.
test('after create() stores a passkey, get() on the same page reaches the broker', async () => {
    const { navigator, requests } = loadBridge(CFG, (req) => {
        if (req.url.endsWith('/register')) {
            return { body: { ok: true, credential: { id: 'cid', rawId: 'cid', type: 'public-key',
                response: { clientDataJSON: 'eA', attestationObject: 'eg' } } } };
        }
        return { body: { ok: true, credential: { id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } } } };
    }, { has: false, install: true });
    const created = await navigator.credentials.create({ publicKey: {
        challenge: new Uint8Array([1]), rp: { id: 'example.com' } } });
    assert.strictEqual(created.id, 'cid');
    const asserted = await navigator.credentials.get({ publicKey: {
        challenge: new Uint8Array([2]), rpId: 'example.com' } });
    assert.strictEqual(asserted.id, 'cid');
    assert.strictEqual(requests.filter((r) => r.url.endsWith('/authenticate')).length, 1,
                       'the just-registered passkey must be usable without a reload');
});

// ── the baked host policy: no page request, so a strict CSP cannot break the decision ──────
// The bridge asks the daemon /has from the page, and a page whose connect-src forbids the
// loopback origin blocks it. bridge_build bakes {blocked, has} into CONFIG instead, so the
// decision needs no request at all.

const BAKED = { port: 12345, token: 'tok', build: 'b1',
                blocked: ['google.com', 'login.live.com'], has: ['example.com'] };

test('a baked policy answers locally, issuing no page request', () => {
    const { bridge, requests } = loadBridge(BAKED, () => ({}));
    assert.deepStrictEqual(plain(bridge.siteFlagsLocal()), { has: true, install: true });
    assert.deepStrictEqual(plain(bridge.siteFlags()), { has: true, install: true });
    assert.strictEqual(requests.filter((r) => r.url.includes('/has')).length, 0,
                       'the baked policy must not be re-asked from the page');
});

test('a baked policy keeps the bridge out of a host that refuses the override', () => {
    const { bridge, navigator } = loadBridge(BAKED, () => ({}), { host: 'accounts.google.com' });
    assert.deepStrictEqual(plain(bridge.siteFlagsLocal()), { has: false, install: false });
    assert.strictEqual(bridge.install(), false);
    assert.strictEqual(navigator.credentials.create.name, 'nativeCreate',
                       'a blocked host is left exactly as found');
});

test('a parent-domain entry covers a subdomain, as the daemon matches it', () => {
    const { bridge } = loadBridge(BAKED, () => ({}), { host: 'login.example.com' });
    assert.deepStrictEqual(plain(bridge.siteFlagsLocal()), { has: true, install: true });
    assert.strictEqual(bridge.hostMatches('example.com', 'example.com'), true);
    assert.strictEqual(bridge.hostMatches('evil-example.com', 'example.com'), false,
                       'a suffix match must be on a dot boundary');
});

test('get() reaches the broker for a baked host with no probe at all', async () => {
    const { navigator, requests } = loadBridge(BAKED, () => ({ body: { ok: true, credential: {
        id: 'cid', rawId: 'cid', type: 'public-key',
        response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } } } }));
    const cred = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1]) } });
    assert.strictEqual(cred.id, 'cid');
    assert.strictEqual(requests.filter((r) => r.url.includes('/has')).length, 0);
    assert.strictEqual(requests.filter((r) => r.url.endsWith('/authenticate')).length, 1);
});

test('a strict CSP switches the bridge to the popup transport instead of refusing', () => {
    // The baked lists only say "the bridge MAY operate on this host". Whether the page can reach
    // the daemon DIRECTLY is the page's own probe — and on github.com it is refused, because
    // `connect-src` does not name the loopback origin. That is not a dead end any more: the
    // policy governs the requests a document makes, not the documents a page opens, so the
    // ceremony goes through a page the daemon serves. Being left native is not an option either
    // — qutebrowser 3.7 has no WebAuthn of its own, so a native ceremony never settles.
    const { bridge, navigator } = loadBridge(BAKED, () => ({}), { csp: true });
    assert.strictEqual(bridge.siteFlags().install, true, 'the baked policy does allow the host');
    assert.strictEqual(bridge.probeHealthy(), false, 'the page probe is refused');
    assert.strictEqual(bridge.install(), true, 'the page is patched, not left silent');
    assert.strictEqual(bridge.transport(), 'popup', 'and the transport follows the probe');
    assert.doesNotMatch(String(navigator.credentials.create), /nativeCreate/);
});

test('the popup carries the request, and the token never rides in its URL', async () => {
    const { bridge, navigator, popups, deliver } = loadBridge(BAKED, () => ({}), { csp: true });
    const pending = navigator.credentials.get({ publicKey: {
        challenge: new Uint8Array([1]), rpId: 'example.com' } });
    await Promise.resolve();            // get() reaches brokerRequest on a microtask
    assert.strictEqual(popups.length, 1, 'one ceremony window');
    assert.match(popups[0].url, /^http:\/\/127\.0\.0\.1:12345\/ceremony\.html$/);
    assert.doesNotMatch(popups[0].url, /tok/, 'the token is not in the URL');

    deliver(popups[0], { t: 'ready' });
    assert.strictEqual(popups[0].sent.length, 1);
    assert.strictEqual(popups[0].sent[0].path, '/authenticate');
    assert.strictEqual(popups[0].sent[0].token, 'tok', 'handed over out of band, not in a URL');
    assert.strictEqual(popups[0].sent[0].reqId.length, 32);

    deliver(popups[0], { t: 'response', reqId: popups[0].sent[0].reqId, data: { ok: true,
        backend: 'token', credential: { id: 'cid', rawId: 'cid', type: 'public-key',
            response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } } } });
    const cred = await pending;
    assert.strictEqual(cred.id, 'cid');
    assert.strictEqual(popups[0].closed, true, 'the window closes itself');
});

test('a message from anywhere but the ceremony window is ignored', async () => {
    const { navigator, popups, deliver } = loadBridge(BAKED, () => ({}), { csp: true });
    const pending = navigator.credentials.get({ publicKey: {
        challenge: new Uint8Array([1]), rpId: 'example.com' } });
    await Promise.resolve();
    deliver({}, { t: 'ready' });                                    // not the popup
    assert.strictEqual(popups[0].sent.length, 0, 'a foreign "ready" must not receive the token');
    deliver(popups[0], { t: 'response', reqId: 'x', data: { ok: true, credential: {} } });
    assert.strictEqual(popups[0].closed, false, 'a foreign response must not settle the promise');
    deliver(popups[0], { t: 'ready' });
    deliver(popups[0], { t: 'response', reqId: popups[0].sent[0].reqId, data: { ok: true,
        backend: 'token', credential: { id: 'ok', rawId: 'ok', type: 'public-key',
            response: { clientDataJSON: 'eA', authenticatorData: 'eQ', signature: 'eg' } } } });
    assert.strictEqual((await pending).id, 'ok');
});

test('a blocked ceremony window is named as such', async () => {
    const { navigator } = loadBridge(BAKED, () => ({}), { csp: true, popupBlocked: true });
    const settled = await navigator.credentials.get({ publicKey: {
        challenge: new Uint8Array([1]), rpId: 'example.com' } })
        .then(() => 'resolved', (e) => 'rejected: ' + e.message);
    assert.match(settled, /blocked the sign-in window/);
});

test('with a CSP but no baked policy the bridge falls back to probing, as before', () => {
    const { bridge } = loadBridge(CFG, () => ({}), { csp: true });
    assert.strictEqual(bridge.siteFlagsLocal(), null, 'no baked lists to decide from');
    assert.strictEqual(bridge.daemonReachable(), false, 'nothing vouches for a reachable daemon');
    assert.strictEqual(bridge.install(), false, 'so the page is left untouched');
});
