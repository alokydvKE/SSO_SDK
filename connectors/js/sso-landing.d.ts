/** Types for sso-landing.js. */

export type Reason =
  | "INVALID_CODE" | "NO_ACCOUNT" | "ACCOUNT_DISABLED" | "EMAIL_NOT_VERIFIED" | "SIGN_IN_REFUSED"
  | "ACCESS_DENIED" | "SSO_REJECTED" | "SSO_UNAVAILABLE" | "SERVER_ERROR" | "SOURCE_NOT_ALLOWED"
  | "UNKNOWN_TARGET" | "TARGET_NOT_LAUNCHABLE" | "INVALID_REQUEST" | "POPUP_BLOCKED"
  | (string & {}); // your own, from SignInRefused / SsoRefused

export interface Success<T = unknown> {
  ok: true;
  status: number;
  /** Your backend's answer: the login response for redeem, {launch_url, expires_in} for launch. */
  data: T;
}

export interface Failure {
  ok: false;
  reason: Reason;
  /** Safe to show to the person. */
  message: string;
  /** HTTP status; 0 when the server couldn't be reached or a tab couldn't open. */
  status: number;
  /** The person's email, once the SSO has verified it. */
  email?: string;
  /** Extra fields your backend added (e.g. a support link). */
  [field: string]: unknown;
}

export type Result<T = unknown> = Success<T> | Failure;

export interface RequestOptions {
  /** Default "/api/sso/login" (redeem) or "/api/sso/open" (openApp). */
  endpoint?: string;
  /** Added to the request, e.g. { Authorization: "Bearer …" }; a function is called each time. */
  headers?: Record<string, string> | (() => Record<string, string> | Promise<Record<string, string>>);
  /** Default "same-origin". "include" when the backend is on another origin and uses cookies. */
  credentials?: RequestCredentials;
  fetch?: typeof fetch;
  window?: Window;
}

export interface LandingOptions<T = unknown> extends RequestOptions {
  /** Store the session your backend returned, then navigate. Default: go to `next`. */
  onSuccess?: (data: T) => void | Promise<void>;
  /** Show the failure your way. Default: the message in `errorElement`, or the page. */
  onError?: (failure: Failure) => void | Promise<void>;
  /** Where to go after signing in when there is no onSuccess. Default "/". */
  next?: string;
  errorElement?: HTMLElement;
  /** Adds a "Sign in with your password" link to the default error. */
  loginUrl?: string;
  loginText?: string;
}

export interface OpenAppOptions extends RequestOptions {
  /** Data for the target app (a JSON object, up to 32 KB); it arrives as identity.context. */
  context?: Record<string, unknown>;
  /** Navigate this tab instead of opening a new one. */
  sameTab?: boolean;
}

export declare const MESSAGES: Readonly<Record<string, string>>;
export declare function readCode(location?: Location | URL): string | null;
export declare function addressWithoutCode(location?: Location | URL): string;
export declare function redeemOnce<T = unknown>(options?: RequestOptions): Promise<Result<T>>;
export declare function handleLanding<T = unknown>(options?: LandingOptions<T>): Promise<Result<T>>;
export declare function openApp(target: string, options?: OpenAppOptions): Promise<Result<{ launch_url: string; expires_in: number }>>;
