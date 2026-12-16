/*
 * sso-landing.js: the browser half of an SSO integration. No dependencies,
 * any framework; an ES module (copy the file into your frontend).
 *
 *   // The /sso page (a public route): sign in once, then go home.
 *   import { handleLanding } from "./sso-landing.js";
 *   handleLanding({
 *     endpoint: "/api/sso/login",           // your backend (sso-client add_sso, PHP serveRedeem...)
 *     onSuccess: (session) => { saveSession(session); location.replace("/"); },
 *   });
 *
 *   // A button that opens another app signed in (call it inside the click).
 *   import { openApp } from "./sso-landing.js";
 *   button.onclick = () => openApp("persona_ai", { endpoint: "/api/sso/open", headers: authHeaders() });
 *
 * Every function resolves to { ok: true, data } or
 * { ok: false, reason, message, status, email? } and never throws for a
 * failed request. `message` is safe to show; switch on `reason` for your own
 * screens (INVALID_CODE, NO_ACCOUNT, ACCOUNT_DISABLED, SSO_UNAVAILABLE...).
 */

/** Messages for each reason, when the backend sends none. */
export const MESSAGES = Object.freeze({
  INVALID_CODE: "This sign-in link has expired or was already used. Go back and open the app again.",
  NO_ACCOUNT: "There's no account for this email in this app yet. Ask your admin to add you.",
  ACCOUNT_DISABLED: "Your account in this app is switched off. Ask your admin.",
  EMAIL_NOT_VERIFIED: "Confirm your email first: use the link in your invite email, then try again.",
  SIGN_IN_REFUSED: "You can't sign in to this app right now. Ask your admin.",
  ACCESS_DENIED: "You don't have access to this app. Ask your admin.",
  SSO_REJECTED: "We couldn't verify this sign-in. Please sign in with your password.",
  SSO_UNAVAILABLE: "Single sign-on isn't available right now. Try again in a moment, or sign in with your password.",
  SERVER_ERROR: "Something went wrong while signing you in. Please try again.",
  SOURCE_NOT_ALLOWED: "This app isn't allowed to open that app. Ask your admin.",
  UNKNOWN_TARGET: "That app isn't available.",
  TARGET_NOT_LAUNCHABLE: "That app can't be opened this way yet. Ask your admin.",
  INVALID_REQUEST: "That request isn't valid.",
  POPUP_BLOCKED: "Your browser blocked the new tab. Allow pop-ups for this site, then try again.",
});

const CODE_PATTERN = /^[A-Za-z0-9_-]{20,200}$/;

/** One sign-in per page: React StrictMode and double renders share it. */
const landings = new WeakMap();

/**
 * The one-time code in the address: "#code=…", "#/sso?code=…" (hash routers)
 * or "?code=…". null when there is none.
 */
export function readCode(location = globalThis.location) {
  const hash = String(location.hash || "").replace(/^#/, "");
  const query = hash.includes("?") ? hash.slice(hash.indexOf("?") + 1) : hash;
  return new URLSearchParams(query).get("code") || new URLSearchParams(location.search || "").get("code") || null;
}

/** The current address without the code (other parameters are kept). */
export function addressWithoutCode(location = globalThis.location) {
  const url = new URL(location.href);
  url.searchParams.delete("code");
  let hash = url.hash.replace(/^#/, "");
  const q = hash.indexOf("?");
  if (q >= 0) {
    const params = new URLSearchParams(hash.slice(q + 1));
    params.delete("code");
    const rest = params.toString();
    hash = hash.slice(0, q) + (rest ? `?${rest}` : "");
  } else if (hash && new URLSearchParams(hash).has("code")) {
    const params = new URLSearchParams(hash);
    params.delete("code");
    hash = params.toString();
  }
  return url.pathname + url.search + (hash ? `#${hash}` : "");
}

/**
 * Read the code, take it out of the address bar at once, and post it to your
 * backend: once per page, however often it is called.
 *
 * options: endpoint ("/api/sso/login"), headers (object or function),
 * credentials ("same-origin"), fetch, window
 */
export function redeemOnce(options = {}) {
  const win = options.window || globalThis;
  const pending = landings.get(win);
  if (pending) return pending;

  const code = readCode(win.location);
  if (code) win.history.replaceState(win.history.state, "", addressWithoutCode(win.location));
  const result = !code || !CODE_PATTERN.test(code)
    ? Promise.resolve(failure("INVALID_CODE", 400, { message: code ? undefined : "This sign-in link is incomplete. Go back and open the app again." }))
    : postJson(options.endpoint || "/api/sso/login", { code }, options);
  landings.set(win, result);
  return result;
}

/**
 * The whole /sso page: redeemOnce, then onSuccess(data) or onError(failure).
 * Without onSuccess it goes to `next` ("/"), for backends that set a session
 * cookie. Without onError the message is shown in `errorElement` (or the
 * page), with a link to `loginUrl` when given.
 */
export async function handleLanding(options = {}) {
  const win = options.window || globalThis;
  const result = await redeemOnce(options);
  if (result.ok) {
    if (options.onSuccess) await options.onSuccess(result.data);
    else win.location.replace(options.next || "/");
  } else if (options.onError) {
    await options.onError(result);
  } else {
    showFailure(win.document, result, options);
  }
  return result;
}

/**
 * Open another app signed in as the current person. Call it inside the click
 * handler: the tab is opened before the request, or popup blockers stop it.
 *
 * options: endpoint ("/api/sso/open"), context (a JSON object for the
 * target), sameTab (navigate this tab instead), headers, credentials, fetch, window
 */
export async function openApp(target, options = {}) {
  const win = options.window || globalThis;
  let tab = null;
  if (!options.sameTab) {
    // No "noopener" here: with it, open() returns null and the tab can't be
    // sent on. The opener link is cut below, before the tab leaves this site.
    tab = win.open("about:blank", "_blank");
    if (!tab) return failure("POPUP_BLOCKED", 0);
    try {
      tab.opener = null;
    } catch {
      /* some browsers make it read-only once cut */
    }
  }
  const body = { target };
  if (options.context !== undefined) body.context = options.context;
  const result = await postJson(options.endpoint || "/api/sso/open", body, options);
  const url = result.ok && result.data && result.data.launch_url;
  if (!result.ok || typeof url !== "string" || !/^https?:\/\//i.test(url)) {
    if (tab) tab.close();
    return result.ok ? failure("SSO_UNAVAILABLE", 502) : result;
  }
  if (tab) tab.location.replace(url);
  else win.location.assign(url);
  return result;
}

/* ── helpers ─────────────────────────────────────────────────────────── */

async function postJson(endpoint, payload, options) {
  const fetchFn = options.fetch || globalThis.fetch.bind(globalThis);
  const extra = typeof options.headers === "function" ? await options.headers() : options.headers;
  let response;
  try {
    response = await fetchFn(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", ...(extra || {}) },
      body: JSON.stringify(payload),
      credentials: options.credentials || "same-origin",
      cache: "no-store",
    });
  } catch {
    return failure("SSO_UNAVAILABLE", 0, { message: "Can't reach the server. Check your connection and try again." });
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (response.ok) return { ok: true, status: response.status, data };
  const body = data && typeof data === "object" ? data : {};
  const reason = typeof body.reason === "string" ? body.reason : reasonFor(response.status);
  const message = typeof body.message === "string" ? body.message
    : typeof body.detail === "string" ? body.detail : undefined;
  return failure(reason, response.status, { ...body, message });
}

function reasonFor(status) {
  if (status === 400) return "INVALID_CODE";
  if (status === 404) return "NO_ACCOUNT";
  if (status === 422) return "INVALID_REQUEST";
  if (status >= 500 || status === 0) return status === 500 ? "SERVER_ERROR" : "SSO_UNAVAILABLE";
  return "SIGN_IN_REFUSED";
}

function failure(reason, status, extra = {}) {
  const message = extra.message || MESSAGES[reason] || MESSAGES.SIGN_IN_REFUSED;
  return { ...extra, ok: false, reason, status, message };
}

function showFailure(document, result, options) {
  if (!document) return;
  const box = options.errorElement || document.body;
  const alert = document.createElement("div");
  alert.setAttribute("role", "alert");
  alert.className = "sso-landing-error";
  const text = document.createElement("p");
  text.textContent = result.message; // text, never HTML
  alert.appendChild(text);
  if (options.loginUrl) {
    const link = document.createElement("a");
    link.href = options.loginUrl;
    link.textContent = options.loginText || "Sign in with your password";
    alert.appendChild(link);
  }
  box.appendChild(alert);
}
