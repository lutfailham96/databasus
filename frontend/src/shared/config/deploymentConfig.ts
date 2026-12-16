interface RuntimeConfig {
  GITHUB_CLIENT_ID?: string;
  GOOGLE_CLIENT_ID?: string;
  IS_OIDC_CONFIGURED?: string;
  OIDC_DISPLAY_NAME?: string;
  IS_EMAIL_CONFIGURED?: string;
  CLOUDFLARE_TURNSTILE_SITE_KEY?: string;
}

declare global {
  interface Window {
    __RUNTIME_CONFIG__?: RuntimeConfig;
  }
}

// Tests import this module outside a browser, where window does not exist.
const runtimeConfig = globalThis.window?.__RUNTIME_CONFIG__;

// The page and the API share one origin in every mode: the development server proxies /api to the
// backend, so the session cookie is first-party.
export function getApplicationServer() {
  return window.location.origin;
}

// eslint-disable-next-line i18next/no-literal-string -- version identifier of a development build
export const APP_VERSION = (import.meta.env.VITE_APP_VERSION as string) || 'dev';

export const GITHUB_CLIENT_ID =
  runtimeConfig?.GITHUB_CLIENT_ID || import.meta.env.VITE_GITHUB_CLIENT_ID || '';

export const GOOGLE_CLIENT_ID =
  runtimeConfig?.GOOGLE_CLIENT_ID || import.meta.env.VITE_GOOGLE_CLIENT_ID || '';

// Single sign-on runs through the backend: only it holds the provider's discovery document, the
// code verifier and the nonce. The browser only learns whether the button belongs on the page.
export const IS_OIDC_CONFIGURED = runtimeConfig?.IS_OIDC_CONFIGURED === 'true';

export const OIDC_DISPLAY_NAME = runtimeConfig?.OIDC_DISPLAY_NAME || '';

export const IS_EMAIL_CONFIGURED =
  runtimeConfig?.IS_EMAIL_CONFIGURED === 'true' ||
  import.meta.env.VITE_IS_EMAIL_CONFIGURED === 'true';

export const CLOUDFLARE_TURNSTILE_SITE_KEY =
  runtimeConfig?.CLOUDFLARE_TURNSTILE_SITE_KEY ||
  import.meta.env.VITE_CLOUDFLARE_TURNSTILE_SITE_KEY ||
  '';
