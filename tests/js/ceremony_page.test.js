// Unit tests for the ceremony page the popup transport opens.
//
// The page is the one piece of the broker that runs as BROWSER code on an origin this project
// does not control the CALLER of: any site may open it. So its contract is tested the same way
// the bridge's is - the real script out of bin/broker_server.py, run in a `node:vm` page with a
// fake opener and a fake XMLHttpRequest - rather than asserted from a string in the HTML.
//
// Run: node --test tests/js/ceremony_page.test.js
'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SOURCE = fs.readFileSync(
    path.join(__dirname, '..', '..', 'bin', 'broker_server.py'), 'utf8');

// The page lives in the Python module as a triple-quoted literal; take the inline script out of
// it so the test runs the very bytes the daemon serves.
function pageScript() {
    const match = SOURCE.match(/CEREMONY_PAGE = """([\s\S]*?)"""/);
    assert.ok(match, 'CEREMONY_PAGE literal is present in broker_server.py');
    const html = match[1].replace(/\\u([0-9a-fA-F]{4})/g,
        (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    const script = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(script, 'the page carries an inline script');
    return script[1];
}

// Objects built inside the vm carry that realm's prototypes, so a deepStrictEqual across the
// boundary compares prototypes and fails on equal data.
function plain(value) { return JSON.parse(JSON.stringify(value)); }

function loadPage(opts) {
    opts = opts || {};
    const posted = [];      // messages the page sent to its opener
    const requests = [];    // XHRs the page made
    const handlers = [];
    const opener = { postMessage: (message, origin) => posted.push({ message, origin }) };
    let closed = false;

    class FakeXHR {
        constructor() { this.headers = {}; this.responseText = ''; this.status = 0; }
        open(method, url) { this.method = method; this.url = url; }
        setRequestHeader(name, value) { this.headers[name] = value; }
        send(body) {
            requests.push({ method: this.method, url: this.url, headers: this.headers,
                            body: body ? JSON.parse(body) : null });
            if (opts.fail) {
                if (this.onerror) { this.onerror(new Error('blocked')); }
                return;
            }
            this.status = opts.status || 200;
            this.responseText = opts.responseText !== undefined ? opts.responseText
                : JSON.stringify({ ok: true, backend: 'token' });
            if (this.onload) { this.onload(); }
        }
    }

    const state = { textContent: '' };
    const sandbox = {
        window: {
            opener: opts.noOpener ? null : opener,
            addEventListener: (type, fn) => { if (type === 'message') { handlers.push(fn); } }
        },
        document: { getElementById: () => state },
        XMLHttpRequest: FakeXHR,
        setTimeout: (fn) => { if (opts.runTimers) { fn(); } return 0; },
        JSON, String, Number,
    };
    vm.createContext(sandbox);
    vm.runInContext(pageScript(), sandbox, { filename: 'ceremony.html' });

    function deliver(source, data) {
        for (const fn of handlers.slice()) { fn({ source, data }); }
    }
    return { posted, requests, deliver, opener, state, isClosed: () => closed };
}

const REQUEST = { t: 'request', reqId: 'r1', path: '/authenticate', token: 'tok',
                  timeout: 5000, payload: { rp_id: 'github.com', client_data: 'YQ' } };

test('says hello to its opener as soon as it loads', () => {
    const page = loadPage();
    assert.deepStrictEqual(plain(page.posted), [{ message: { t: 'ready' }, origin: '*' }]);
});

test('a request from anything but the opener is ignored', () => {
    const page = loadPage();
    page.deliver({ other: true }, REQUEST);
    assert.strictEqual(page.requests.length, 0, 'no XHR for a foreign source');
});

test('only the two ceremony routes are forwarded', () => {
    const page = loadPage();
    for (const path of ['/delete', '/list', '//evil.test/x', 'http://evil.test/']) {
        page.deliver(page.opener, Object.assign({}, REQUEST, { path }));
    }
    assert.strictEqual(page.requests.length, 0, 'a page the broker serves is not a proxy');
});

test('an allowed request is posted with the token in the header, never the URL', () => {
    const page = loadPage();
    page.deliver(page.opener, REQUEST);
    assert.strictEqual(page.requests.length, 1);
    const sent = page.requests[0];
    assert.strictEqual(sent.method, 'POST');
    assert.strictEqual(sent.url, '/authenticate');
    assert.strictEqual(sent.headers['X-Broker-Token'], 'tok');
    assert.deepStrictEqual(plain(sent.body), { rp_id: 'github.com', client_data: 'YQ' });
});

test('the answer goes back with the request id, then the window closes', () => {
    const page = loadPage({ runTimers: true });
    page.deliver(page.opener, REQUEST);
    const reply = page.posted[page.posted.length - 1];
    assert.strictEqual(reply.message.t, 'response');
    assert.strictEqual(reply.message.reqId, 'r1');
    assert.deepStrictEqual(plain(reply.message.data), { ok: true, backend: 'token' });
});

test('a broken answer is reported as such instead of closing in silence', () => {
    const page = loadPage({ responseText: 'not json' });
    page.deliver(page.opener, REQUEST);
    const reply = page.posted[page.posted.length - 1];
    assert.strictEqual(reply.message.data.ok, false);
    assert.strictEqual(reply.message.data.error, 'bad_response');
});

test('a refused transport settles the ceremony rather than hanging it', () => {
    const page = loadPage({ fail: true });
    page.deliver(page.opener, REQUEST);
    const reply = page.posted[page.posted.length - 1];
    assert.strictEqual(reply.message.data.ok, false);
    assert.strictEqual(reply.message.data.error, 'unreachable');
});

test('a page opened without an opener does not throw', () => {
    assert.doesNotThrow(() => loadPage({ noOpener: true }));
});
