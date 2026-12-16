// cd connectors/js && node --test   (Node 18+)
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  MESSAGES, addressWithoutCode, handleLanding, openApp, readCode, redeemOnce,
} from "../sso-landing.js";

const CODE = "Abc_123-xyzABC_123-xyz0";

/** A browser window, as much as the helper uses of one. */
function fakeWindow(address, { popupBlocked = false } = {}) {
  const url = new URL(address);
  const calls = { addresses: [], navigations: [], tabs: [] };
  const win = {
    calls,
    location: {
      get href() { return url.href; },
      get hash() { return url.hash; },
      get search() { return url.search; },
      replace(to) { calls.navigations.push(["replace", to]); },
      assign(to) { calls.navigations.push(["assign", to]); },
    },
    history: {
      state: { router: 1 },
      replaceState(state, _title, to) {
        calls.addresses.push(to);
        url.href = new URL(to, url).href;
      },
    },
    open() {
      if (popupBlocked) return null;
      const tab = {
        opener: win, closed: false, url: "about:blank", openerWhenSent: undefined,
        location: { replace(to) { tab.openerWhenSent = tab.opener; tab.url = to; } },
        close() { tab.closed = true; },
      };
      calls.tabs.push(tab);
      return tab;
    },
    document: fakeDocument(),
  };
  return win;
}

function fakeDocument() {
  const element = (tag) => ({
    tag, children: [], attributes: {}, textContent: "", href: "",
    setAttribute(name, value) { this.attributes[name] = value; },
    appendChild(child) { this.children.push(child); },
  });
  return { body: element("body"), createElement: element };
}

/** fetch that answers from a list and records what was sent. */
function fakeFetch(...answers) {
  const calls = [];
  const fn = async (endpoint, init) => {
    calls.push({ endpoint, init, body: JSON.parse(init.body) });
    const answer = answers.shift();
    if (answer instanceof Error) throw answer;
    return new Response(JSON.stringify(answer.body ?? {}), { status: answer.status ?? 200 });
  };
  fn.calls = calls;
  return fn;
}

test("reads the code from the fragment, a hash route, or the query", () => {
  assert.equal(readCode(new URL(`https://a.test/sso#code=${CODE}`)), CODE);
  assert.equal(readCode(new URL(`https://a.test/#/sso?code=${CODE}&tab=2`)), CODE);
  assert.equal(readCode(new URL(`https://a.test/sso?code=${CODE}`)), CODE);
  assert.equal(readCode(new URL("https://a.test/sso")), null);
});

test("takes only the code out of the address", () => {
  assert.equal(addressWithoutCode(new URL(`https://a.test/sso#code=${CODE}`)), "/sso");
  assert.equal(addressWithoutCode(new URL(`https://a.test/app/#/sso?code=${CODE}&tab=2`)), "/app/#/sso?tab=2");
  assert.equal(addressWithoutCode(new URL(`https://a.test/sso?code=${CODE}&x=1`)), "/sso?x=1");
  assert.equal(addressWithoutCode(new URL(`https://a.test/sso#code=${CODE}&next=%2Fa`)), "/sso#next=%2Fa");
  assert.equal(addressWithoutCode(new URL("https://a.test/#/dashboard")), "/#/dashboard");
});

test("redeems once, after taking the code out of the address bar", async () => {
  const win = fakeWindow(`https://a.test/sso#code=${CODE}`);
  const fetch = fakeFetch({ body: { token: "t1" } });
  const first = redeemOnce({ window: win, fetch, endpoint: "/api/sso/login" });
  assert.deepEqual(win.calls.addresses, ["/sso"]);          // before any answer
  const second = redeemOnce({ window: win, fetch });         // StrictMode's second run
  assert.equal(first, second);
  assert.deepEqual(await first, { ok: true, status: 200, data: { token: "t1" } });
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].endpoint, "/api/sso/login");
  assert.deepEqual(fetch.calls[0].body, { code: CODE });
  assert.equal(fetch.calls[0].init.credentials, "same-origin");
  assert.equal(fetch.calls[0].init.cache, "no-store");
});

test("a missing or broken code fails without a request", async () => {
  const fetch = fakeFetch();
  const missing = await redeemOnce({ window: fakeWindow("https://a.test/sso"), fetch });
  assert.equal(missing.ok, false);
  assert.equal(missing.reason, "INVALID_CODE");
  assert.match(missing.message, /incomplete/);
  const broken = await redeemOnce({ window: fakeWindow("https://a.test/sso#code=<script>"), fetch });
  assert.equal(broken.reason, "INVALID_CODE");
  assert.equal(broken.message, MESSAGES.INVALID_CODE);
  assert.equal(fetch.calls.length, 0);
});

test("the backend's reason, message and fields come through", async () => {
  const fetch = fakeFetch({ status: 404, body: { reason: "NO_ACCOUNT", message: "Ask Ana.", email: "x@a.test" } });
  const result = await redeemOnce({ window: fakeWindow(`https://a.test/sso#code=${CODE}`), fetch });
  assert.deepEqual(result, { ok: false, reason: "NO_ACCOUNT", status: 404, message: "Ask Ana.", email: "x@a.test" });
});

test("other backends: a plain detail and the status are understood", async () => {
  const fetch = fakeFetch({ status: 400, body: { detail: "Code expired" } });
  const result = await redeemOnce({ window: fakeWindow(`https://a.test/sso#code=${CODE}`), fetch });
  assert.equal(result.reason, "INVALID_CODE");
  assert.equal(result.message, "Code expired");
});

test("an unreachable server is SSO_UNAVAILABLE", async () => {
  const fetch = fakeFetch(new TypeError("Failed to fetch"));
  const result = await redeemOnce({ window: fakeWindow(`https://a.test/sso#code=${CODE}`), fetch });
  assert.equal(result.reason, "SSO_UNAVAILABLE");
  assert.equal(result.status, 0);
});

test("headers may come from a function (e.g. a CSRF token)", async () => {
  const fetch = fakeFetch({ body: {} });
  await redeemOnce({
    window: fakeWindow(`https://a.test/sso#code=${CODE}`), fetch,
    headers: async () => ({ "X-CSRF-Token": "abc" }), credentials: "include",
  });
  assert.equal(fetch.calls[0].init.headers["X-CSRF-Token"], "abc");
  assert.equal(fetch.calls[0].init.headers["Content-Type"], "application/json");
  assert.equal(fetch.calls[0].init.credentials, "include");
});

test("handleLanding: onSuccess gets the session", async () => {
  const win = fakeWindow(`https://a.test/sso#code=${CODE}`);
  let saved = null;
  await handleLanding({ window: win, fetch: fakeFetch({ body: { token: "t2" } }), onSuccess: (s) => { saved = s; } });
  assert.deepEqual(saved, { token: "t2" });
  assert.deepEqual(win.calls.navigations, []);
});

test("handleLanding: without onSuccess it goes to next (cookie sessions)", async () => {
  const win = fakeWindow(`https://a.test/sso#code=${CODE}`);
  await handleLanding({ window: win, fetch: fakeFetch({ body: { ok: true } }), next: "/home" });
  assert.deepEqual(win.calls.navigations, [["replace", "/home"]]);
});

test("handleLanding: the default error shows the message as text, with a login link", async () => {
  const win = fakeWindow(`https://a.test/sso#code=${CODE}`);
  const fetch = fakeFetch({ status: 403, body: { reason: "ACCOUNT_DISABLED", message: "<b>off</b>" } });
  const result = await handleLanding({ window: win, fetch, loginUrl: "/login" });
  assert.equal(result.reason, "ACCOUNT_DISABLED");
  const alert = win.document.body.children[0];
  assert.equal(alert.attributes.role, "alert");
  assert.equal(alert.children[0].textContent, "<b>off</b>");
  assert.equal(alert.children[1].href, "/login");
  assert.deepEqual(win.calls.navigations, []);
});

test("openApp: a new tab, cut from this page, sent to the launch link", async () => {
  const win = fakeWindow("https://a.test/dashboard");
  const fetch = fakeFetch({ body: { launch_url: "https://b.test/sso#code=xyz", expires_in: 60 } });
  const result = await openApp("persona_ai", { window: win, fetch, context: { project: 12 } });
  assert.equal(result.ok, true);
  assert.deepEqual(fetch.calls[0].body, { target: "persona_ai", context: { project: 12 } });
  assert.equal(fetch.calls[0].endpoint, "/api/sso/open");
  const [tab] = win.calls.tabs;
  assert.equal(tab.url, "https://b.test/sso#code=xyz");
  assert.equal(tab.openerWhenSent, null);
  assert.equal(tab.closed, false);
});

test("openApp: a refused launch closes the tab and says why", async () => {
  const win = fakeWindow("https://a.test/dashboard");
  const fetch = fakeFetch({ status: 403, body: { reason: "SOURCE_NOT_ALLOWED", message: "Not allowed." } });
  const result = await openApp("insignai", { window: win, fetch });
  assert.equal(result.reason, "SOURCE_NOT_ALLOWED");
  assert.equal(win.calls.tabs[0].closed, true);
});

test("openApp: only http(s) links are followed", async () => {
  const win = fakeWindow("https://a.test/dashboard");
  const result = await openApp("x", { window: win, fetch: fakeFetch({ body: { launch_url: "javascript:alert(1)" } }) });
  assert.equal(result.ok, false);
  assert.equal(win.calls.tabs[0].closed, true);
  assert.equal(win.calls.tabs[0].url, "about:blank");
});

test("openApp: a blocked popup fails before any request", async () => {
  const fetch = fakeFetch();
  const result = await openApp("x", { window: fakeWindow("https://a.test/", { popupBlocked: true }), fetch });
  assert.equal(result.reason, "POPUP_BLOCKED");
  assert.equal(fetch.calls.length, 0);
});

test("openApp: sameTab navigates this tab", async () => {
  const win = fakeWindow("https://a.test/");
  await openApp("x", { window: win, sameTab: true, fetch: fakeFetch({ body: { launch_url: "https://b.test/sso#code=1" } }) });
  assert.deepEqual(win.calls.navigations, [["assign", "https://b.test/sso#code=1"]]);
  assert.equal(win.calls.tabs.length, 0);
});
