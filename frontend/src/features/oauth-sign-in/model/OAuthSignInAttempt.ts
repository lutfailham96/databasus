import { userApi } from '@/entities/users';
import { getOAuthRedirectUri } from '@/features/oauth-sign-in/model/getOAuthRedirectUri';
import { beginAuthIntent } from '@/shared/auth';
import { parseApplicationPath } from '@/shared/navigation';

export type OAuthProvider = 'github' | 'google' | 'oidc';
export interface OAuthSignInAttempt {
  state: string;
  provider: OAuthProvider;
  createdAt: number;
  redirectUri: string;
  returnPath?: string;
}
const ATTEMPT_KEY = 'databasus_oauth_sign_in_attempt';
const ATTEMPT_TTL_MS = 10 * 60 * 1000;

export const createOAuthSignInAttempt = (
  provider: Exclude<OAuthProvider, 'oidc'>,
): OAuthSignInAttempt => {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const attempt = {
    provider,
    state: Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(''),
    createdAt: Date.now(),
    redirectUri: getOAuthRedirectUri(),
    returnPath: parseApplicationPath(window.location.pathname)
      ? window.location.pathname
      : undefined,
  };

  beginAuthIntent();
  sessionStorage.setItem(ATTEMPT_KEY, JSON.stringify(attempt));
  return attempt;
};

// The single sign-on state is not the browser's invention: the backend issues it together with
// the authorization URL, because only it holds the code verifier and the nonce behind it.
export const startOidcSignInAttempt = async (): Promise<{
  authorizationUrl: string;
  attempt: OAuthSignInAttempt;
}> => {
  const redirectUri = getOAuthRedirectUri();
  const start = await userApi.startOidcSignIn({ redirectUri });
  const attempt: OAuthSignInAttempt = {
    provider: 'oidc',
    state: start.state,
    createdAt: Date.now(),
    redirectUri,
    returnPath: parseApplicationPath(window.location.pathname)
      ? window.location.pathname
      : undefined,
  };

  beginAuthIntent();
  sessionStorage.setItem(ATTEMPT_KEY, JSON.stringify(attempt));
  return { authorizationUrl: start.authorizationUrl, attempt };
};

export const consumeOAuthSignInAttempt = (state: string | null): OAuthSignInAttempt => {
  const raw = sessionStorage.getItem(ATTEMPT_KEY);
  if (!raw || !state) throw new Error('OAuth sign-in attempt is missing');
  const attempt: OAuthSignInAttempt = JSON.parse(raw);

  if (
    !attempt ||
    typeof attempt.state !== 'string' ||
    attempt.state.length < 32 ||
    state !== attempt.state ||
    !['github', 'google', 'oidc'].includes(attempt.provider) ||
    !Number.isFinite(attempt.createdAt) ||
    attempt.createdAt > Date.now() ||
    Date.now() - attempt.createdAt >= ATTEMPT_TTL_MS ||
    attempt.redirectUri !== getOAuthRedirectUri()
  )
    throw new Error('OAuth sign-in attempt is invalid');

  sessionStorage.removeItem(ATTEMPT_KEY);
  return {
    ...attempt,
    returnPath:
      typeof attempt.returnPath === 'string' && parseApplicationPath(attempt.returnPath)
        ? attempt.returnPath
        : undefined,
  };
};
