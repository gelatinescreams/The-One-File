import { envBool } from "./env";
import * as db from "./database";
import { readFileSync, writeFileSync, existsSync, chmodSync } from "fs";
import { join } from "path";
import { createHash } from "crypto";

export function hashTokenSync(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

const KEY_FILE_PATH = join(process.env.DATA_DIR || "./data", ".encryption_key");

function isProductionModeAtBoot(): boolean {
  try {
    const authSettings = db.getSetting('authSettings');
    return authSettings ? JSON.parse(authSettings).productionMode === true : false;
  } catch { return false; }
}

const DEBUG_OIDC = envBool(process.env, 'DEBUG_OIDC', false) && !isProductionModeAtBoot();

if (envBool(process.env, 'DEBUG_OIDC', false) && isProductionModeAtBoot()) {
  console.warn('[Security] DEBUG_OIDC is ignored because production mode is enabled.');
  console.warn('[Security] OIDC debug logging stays disabled to avoid exposing sensitive data in logs.');
}

function logOidcError(message: string, ...args: any[]): void {
  if (DEBUG_OIDC) {
    console.error('[OIDC]', message, ...args);
  } else {
    console.error('[OIDC]', message);
  }
}

const MAX_OIDC_STATES = 10000;
const OIDC_STATE_TTL_MS = 10 * 60 * 1000;
const OIDC_FETCH_TIMEOUT_MS = 10000;
const ID_TOKEN_CLOCK_SKEW_MS = parseInt(process.env.OIDC_CLOCK_SKEW_SECONDS || '120') * 1000;
const CSRF_TOKEN_TTL_MS = 60 * 60 * 1000;
const MAX_CSRF_TOKENS = 10000;

function cleanupOldestOidcStates(): void {
  db.cleanupExpiredOidcStates();
  const count = db.countOidcStates();
  if (count <= MAX_OIDC_STATES) return;
  db.deleteOldestOidcStates(count - MAX_OIDC_STATES + 100);
}

let oidcCleanupTimer: ReturnType<typeof setInterval> | null = setInterval(() => {
  db.cleanupExpiredOidcStates();
  db.cleanupExpiredCsrfTokens();
}, 60 * 1000);
if (typeof (oidcCleanupTimer as any).unref === 'function') (oidcCleanupTimer as any).unref();

export function stopOidcCleanupInterval(): void {
  if (oidcCleanupTimer) { clearInterval(oidcCleanupTimer); oidcCleanupTimer = null; }
}

export function oidcCleanupIntervalArmed(): boolean {
  return oidcCleanupTimer !== null;
}

function generateRandomString(length: number): string {
  const array = new Uint8Array(length);
  crypto.getRandomValues(array);
  return base64UrlEncode(array);
}

function generateCodeVerifier(): string {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return base64UrlEncode(array);
}

async function generateCodeChallenge(verifier: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(hash));
}

function base64UrlEncode(buffer: Uint8Array): string {
  let str = '';
  for (const byte of buffer) {
    str += String.fromCharCode(byte);
  }
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

const ENCRYPTION_KEY_LENGTH = 32;
const PBKDF2_ITERATIONS = 600000;
const PBKDF2_SALT_LENGTH = 16;

export function checkEncryptionConfig(): string | null {
  const envKey = process.env.ENCRYPTION_KEY;
  if (envKey) {
    if (envKey.length < 32 || !/^[0-9a-fA-F]+$/.test(envKey)) {
      return 'ENCRYPTION_KEY must be a hex string of at least 32 characters (generate: openssl rand -hex 32).';
    }
    return null;
  }
  let isProduction = false;
  try {
    const authSettings = db.getSetting('authSettings');
    isProduction = authSettings ? JSON.parse(authSettings).productionMode === true : false;
  } catch { isProduction = false; }
  if (isProduction) {
    return 'ENCRYPTION_KEY environment variable is required in production mode (generate: openssl rand -hex 32).';
  }
  return null;
}

const ENCRYPTION_CONFIG_ERROR = checkEncryptionConfig();
if (ENCRYPTION_CONFIG_ERROR) {
  console.error('='.repeat(70));
  console.error('[FATAL]', ENCRYPTION_CONFIG_ERROR);
  console.error('='.repeat(70));
  throw new Error(`[FATAL] ${ENCRYPTION_CONFIG_ERROR}`);
}

async function getEncryptionKeyMaterial(): Promise<Uint8Array> {
  const envKey = process.env.ENCRYPTION_KEY;

  if (envKey) {
    if (envKey.length < 32 || !/^[0-9a-fA-F]+$/.test(envKey)) {
      throw new Error('[FATAL] ENCRYPTION_KEY must be a hex string of at least 32 characters.');
    }
    const encoder = new TextEncoder();
    const hash = await crypto.subtle.digest('SHA-256', encoder.encode(envKey));
    return new Uint8Array(hash);
  }

  const authSettings = db.getSetting('authSettings');
  const isProduction = authSettings ? JSON.parse(authSettings).productionMode : false;

  if (isProduction) {
    throw new Error('[FATAL] ENCRYPTION_KEY environment variable is required in production mode.');
  }

  const keyHex = loadOrCreateKeyFile();
  return new Uint8Array(keyHex.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));
}

function writeKeyFile(keyHex: string): void {
  writeFileSync(KEY_FILE_PATH, keyHex, { mode: 0o600 });
  try { chmodSync(KEY_FILE_PATH, 0o600); } catch {}
}

function loadOrCreateKeyFile(): string {
  if (existsSync(KEY_FILE_PATH)) {
    const existing = readFileSync(KEY_FILE_PATH, 'utf-8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(existing)) return existing;
  }

  const legacyKey = db.getSetting('encryption_key');
  if (legacyKey && /^[0-9a-fA-F]{64}$/.test(legacyKey)) {
    writeKeyFile(legacyKey);
    db.deleteSetting('encryption_key');
    console.warn('='.repeat(70));
    console.warn('[SECURITY] Moved the encryption key out of the database into a protected key file.');
    console.warn('[SECURITY] Location: ' + KEY_FILE_PATH);
    console.warn('[SECURITY] The key is no longer included in backups. Set ENCRYPTION_KEY for production.');
    console.warn('='.repeat(70));
    return legacyKey;
  }

  const keyBytes = new Uint8Array(ENCRYPTION_KEY_LENGTH);
  crypto.getRandomValues(keyBytes);
  const keyHex = Array.from(keyBytes, b => b.toString(16).padStart(2, '0')).join('');
  writeKeyFile(keyHex);
  console.warn('='.repeat(70));
  console.warn('[SECURITY] ENCRYPTION_KEY environment variable not set.');
  console.warn('[SECURITY] A random key was generated and stored in a protected key file (mode 0600).');
  console.warn('[SECURITY] Location: ' + KEY_FILE_PATH);
  console.warn('[SECURITY] The key is excluded from backups. Set ENCRYPTION_KEY and enable production mode for production.');
  console.warn('='.repeat(70));
  return keyHex;
}

const derivedKeyCache: Map<string, Promise<CryptoKey>> = new Map();
const DERIVED_KEY_CACHE_MAX = 256;
let processSalt: Uint8Array | null = null;

function saltHex(salt: Uint8Array): string {
  return Array.from(salt, b => b.toString(16).padStart(2, '0')).join('');
}

function getEncryptionKey(salt: Uint8Array): Promise<CryptoKey> {
  const id = saltHex(salt);
  const hit = derivedKeyCache.get(id);
  if (hit) return hit;
  if (derivedKeyCache.size >= DERIVED_KEY_CACHE_MAX) derivedKeyCache.clear();
  const p = deriveEncryptionKey(salt);
  derivedKeyCache.set(id, p);
  p.catch(() => derivedKeyCache.delete(id));
  return p;
}

async function deriveEncryptionKey(salt: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await getEncryptionKeyMaterial();

  const importedKey = await crypto.subtle.importKey(
    'raw',
    keyMaterial as BufferSource,
    'PBKDF2',
    false,
    ['deriveBits', 'deriveKey']
  );

  return await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    importedKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptSecret(plaintext: string): Promise<string> {
  if (!processSalt) processSalt = crypto.getRandomValues(new Uint8Array(PBKDF2_SALT_LENGTH));
  const salt = processSalt;
  const key = await getEncryptionKey(salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoder = new TextEncoder();
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(plaintext)
  );

  const combined = new Uint8Array(salt.length + iv.length + encrypted.byteLength);
  combined.set(salt);
  combined.set(iv, salt.length);
  combined.set(new Uint8Array(encrypted), salt.length + iv.length);

  return base64UrlEncode(combined);
}

export async function decryptSecret(ciphertext: string): Promise<string> {
  const combined = Uint8Array.from(atob(ciphertext.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

  const isNewFormat = combined.length >= 44;

  if (isNewFormat) {
    const salt = combined.slice(0, PBKDF2_SALT_LENGTH);
    const iv = combined.slice(PBKDF2_SALT_LENGTH, PBKDF2_SALT_LENGTH + 12);
    const encrypted = combined.slice(PBKDF2_SALT_LENGTH + 12);

    const key = await getEncryptionKey(salt);

    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      encrypted
    );

    return new TextDecoder().decode(decrypted);
  } else {
    const legacySalt = new TextEncoder().encode('theonefile-verse-encryption-v1');
    const key = await getEncryptionKey(legacySalt);

    const iv = combined.slice(0, 12);
    const encrypted = combined.slice(12);

    const decrypted = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      encrypted
    );

    return new TextDecoder().decode(decrypted);
  }
}

interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  jwks_uri: string;
  scopes_supported?: string[];
  revocation_endpoint?: string;
}

function isAllowedOidcEndpoint(url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '::1')) return true;
    return false;
  } catch { return false; }
}

async function discoverOidcEndpoints(issuerUrl: string): Promise<OidcDiscovery | null> {
  try {
    if (!isAllowedOidcEndpoint(issuerUrl)) {
      logOidcError('Discovery issuer must use https', { issuer: issuerUrl });
      return null;
    }
    const wellKnownUrl = issuerUrl.replace(/\/$/, '') + '/.well-known/openid-configuration';
    const res = await fetch(wellKnownUrl, { signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS) });
    if (!res.ok) return null;
    const disc = await res.json();
    if (!disc.authorization_endpoint || !disc.token_endpoint) return null;
    if (!isAllowedOidcEndpoint(disc.authorization_endpoint) || !isAllowedOidcEndpoint(disc.token_endpoint) || (disc.jwks_uri && !isAllowedOidcEndpoint(disc.jwks_uri))) {
      logOidcError('Discovery endpoints must use https');
      return null;
    }
    const normExpected = issuerUrl.replace(/\/$/, '');
    const normActual = (disc.issuer || '').replace(/\/$/, '');
    if (normActual && normActual !== normExpected) {
      logOidcError('Discovery issuer mismatch', { expected: normExpected, got: normActual });
      return null;
    }
    return disc;
  } catch {
    return null;
  }
}

export interface OidcAuthUrl {
  url: string;
  state: string;
}

export interface OidcUserInfo {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  picture?: string;
}

export interface OidcTokenResponse {
  access_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  id_token?: string;
}

export async function generateAuthorizationUrl(
  providerId: string,
  baseUrl: string,
  linkUserId?: string,
  postLoginRedirect?: string
): Promise<OidcAuthUrl | null> {
  const provider = db.getOidcProvider(providerId);
  if (!provider || !provider.isActive) return null;

  const codeVerifier = generateCodeVerifier();
  const codeChallenge = await generateCodeChallenge(codeVerifier);
  const state = generateRandomString(32);
  const nonce = generateRandomString(32);
  const redirectUri = `${baseUrl}/auth/callback/${providerId}`;

  cleanupOldestOidcStates();

  const now = new Date();
  const expiresAt = new Date(now.getTime() + OIDC_STATE_TTL_MS);

  db.createOidcState({
    state,
    providerId,
    codeVerifier,
    nonce,
    redirectUri,
    linkUserId: linkUserId || null,
    postLoginRedirect: postLoginRedirect || null,
    createdAt: now.toISOString(),
    expiresAt: expiresAt.toISOString()
  });

  let authUrl = provider.authorizationUrl;

  if (provider.issuerUrl && !authUrl) {
    const discovery = await discoverOidcEndpoints(provider.issuerUrl);
    if (discovery) {
      authUrl = discovery.authorization_endpoint;
    }
  }

  if (!authUrl) return null;

  let scopes = provider.scopes || 'openid email profile';
  if (!scopes.split(' ').includes('openid')) scopes = 'openid ' + scopes;

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: provider.clientId,
    redirect_uri: redirectUri,
    scope: scopes,
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });

  return {
    url: `${authUrl}?${params.toString()}`,
    state
  };
}

export async function exchangeCodeForTokens(
  providerId: string,
  code: string,
  state: string
): Promise<{ tokens: OidcTokenResponse; userInfo: OidcUserInfo; linkUserId?: string; postLoginRedirect?: string } | null> {
  const storedState = db.getOidcState(state);
  if (!storedState || storedState.providerId !== providerId) {
    return null;
  }

  if (new Date(storedState.expiresAt) < new Date()) {
    db.deleteOidcState(state);
    return null;
  }

  db.deleteOidcState(state);

  const provider = db.getOidcProvider(providerId);
  if (!provider) return null;

  let tokenUrl = provider.tokenUrl;
  let userinfoUrl = provider.userinfoUrl;
  let jwksUri = provider.jwksUri;

  if (provider.issuerUrl && (!tokenUrl || !userinfoUrl || !jwksUri)) {
    const discovery = await discoverOidcEndpoints(provider.issuerUrl);
    if (discovery) {
      tokenUrl = tokenUrl || discovery.token_endpoint;
      userinfoUrl = userinfoUrl || discovery.userinfo_endpoint;
      jwksUri = jwksUri || discovery.jwks_uri;
    }
  }

  if (!tokenUrl) return null;

  let clientSecret: string;
  try {
    clientSecret = await decryptSecret(provider.clientSecretEncrypted);
  } catch {
    return null;
  }

  const tokenParams = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: provider.clientId,
    client_secret: clientSecret,
    code,
    redirect_uri: storedState.redirectUri,
    code_verifier: storedState.codeVerifier
  });
  const storedNonce = storedState.nonce;
  const storedLinkUserId = storedState.linkUserId;
  const storedPostLoginRedirect = storedState.postLoginRedirect;

  try {
    const tokenRes = await fetch(tokenUrl, {
      signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS),
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: tokenParams.toString()
    });

    if (!tokenRes.ok) {
      const errText = await tokenRes.text();
      logOidcError('Token exchange failed', errText.substring(0, 200).replace(/access_token[^&]*/gi, 'access_token=[REDACTED]').replace(/refresh_token[^&]*/gi, 'refresh_token=[REDACTED]'));
      return null;
    }

    const tokens: OidcTokenResponse = await tokenRes.json();

    if (tokens.token_type && tokens.token_type.toLowerCase() !== 'bearer') {
      logOidcError('Unsupported token type', tokens.token_type);
      return null;
    }

    let userInfo: OidcUserInfo | null = null;

    if (tokens.id_token) {
      userInfo = await parseIdToken(
        tokens.id_token,
        storedNonce,
        jwksUri,
        provider.issuerUrl,
        provider.clientId
      );
    }

    if (!userInfo && userinfoUrl) {
      const userInfoRes = await fetch(userinfoUrl, {
      signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS),
        headers: { 'Authorization': `Bearer ${tokens.access_token}` }
      });

      if (userInfoRes.ok) {
        userInfo = await userInfoRes.json();
      }
    }

    if (!userInfo || !userInfo.sub) {
      logOidcError('Could not get user info');
      return null;
    }

    return { tokens, userInfo, linkUserId: storedLinkUserId || undefined, postLoginRedirect: storedPostLoginRedirect || undefined };
  } catch (e) {
    logOidcError('Token exchange error', e);
    return null;
  }
}

const MAX_JWKS_CACHE_ENTRIES = 100;
const jwksCache = new Map<string, { keys: JsonWebKey[]; fetchedAt: number }>();

function cleanupJwksCache(): void {
  if (jwksCache.size <= MAX_JWKS_CACHE_ENTRIES) return;

  const entries = Array.from(jwksCache.entries())
    .sort((a, b) => a[1].fetchedAt - b[1].fetchedAt);

  const toRemove = entries.slice(0, jwksCache.size - MAX_JWKS_CACHE_ENTRIES + 10);
  for (const [key] of toRemove) {
    jwksCache.delete(key);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function fetchJwks(jwksUri: string): Promise<JsonWebKey[]> {
  const cached = jwksCache.get(jwksUri);
  if (cached && Date.now() - cached.fetchedAt < 60 * 60 * 1000) {
    return cached.keys;
  }

  const maxRetries = 3;
  const baseDelayMs = 100;

  for (let attempt = 0; attempt < maxRetries; attempt++) {
    try {
      const res = await fetch(jwksUri, { signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS) });
      if (!res.ok) {
        if (attempt < maxRetries - 1) {
          const jitter = new Uint32Array(1); crypto.getRandomValues(jitter);
          const delay = baseDelayMs * Math.pow(2, attempt) + (jitter[0] % 100);
          await sleep(delay);
          continue;
        }
        return [];
      }
      const data = await res.json();
      const keys = data.keys || [];
      cleanupJwksCache();
      jwksCache.set(jwksUri, { keys, fetchedAt: Date.now() });
      return keys;
    } catch {
      if (attempt < maxRetries - 1) {
        const jitter = new Uint32Array(1); crypto.getRandomValues(jitter);
        const delay = baseDelayMs * Math.pow(2, attempt) + (jitter[0] % 100);
        await sleep(delay);
        continue;
      }
      return [];
    }
  }
  return [];
}

function getHashAlgorithm(alg: string): string {
  if (alg.endsWith('384')) return 'SHA-384';
  if (alg.endsWith('512')) return 'SHA-512';
  return 'SHA-256';
}

async function importJwkForVerify(jwk: JsonWebKey, headerAlg?: string): Promise<CryptoKey | null> {
  try {
    const alg = jwk.alg || headerAlg;
    if (!alg) return null;
    let algorithm: RsaHashedImportParams | EcKeyImportParams;

    if (alg.startsWith('RS')) {
      algorithm = { name: 'RSASSA-PKCS1-v1_5', hash: { name: getHashAlgorithm(alg) } };
    } else if (alg.startsWith('ES')) {
      algorithm = { name: 'ECDSA', namedCurve: jwk.crv || 'P-256' };
    } else {
      return null;
    }

    return await crypto.subtle.importKey('jwk', jwk, algorithm, false, ['verify']);
  } catch {
    return null;
  }
}

async function verifyJwtSignature(token: string, jwks: JsonWebKey[]): Promise<boolean> {
  const parts = token.split('.');
  if (parts.length !== 3) return false;

  try {
    const header = JSON.parse(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/')));
    const signature = Uint8Array.from(atob(parts[2].replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const signedData = new TextEncoder().encode(parts[0] + '.' + parts[1]);

    const matchingKeys = header.kid
      ? jwks.filter(k => (k as any).kid === header.kid)
      : jwks;

    for (const jwk of matchingKeys) {
      const key = await importJwkForVerify(jwk, header.alg);
      if (!key) continue;

      const alg = jwk.alg || header.alg;
      if (!alg) continue;
      let verifyAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;

      if (alg.startsWith('RS')) {
        verifyAlg = { name: 'RSASSA-PKCS1-v1_5' };
      } else if (alg.startsWith('ES')) {
        verifyAlg = { name: 'ECDSA', hash: { name: getHashAlgorithm(alg) } };
      } else {
        continue;
      }

      const valid = await crypto.subtle.verify(verifyAlg, key, signature, signedData);
      if (valid) return true;
    }

    return false;
  } catch (e) {
    logOidcError('JWT signature verification error', e);
    return false;
  }
}

async function parseIdToken(
  idToken: string,
  expectedNonce: string,
  jwksUri?: string | null,
  expectedIssuer?: string | null,
  expectedAudience?: string | null
): Promise<OidcUserInfo | null> {
  try {
    const parts = idToken.split('.');
    if (parts.length !== 3) return null;

    if (jwksUri) {
      const jwks = await fetchJwks(jwksUri);
      if (jwks.length === 0) {
        logOidcError('Failed to fetch JWKS for signature verification');
        return null;
      }
      const signatureValid = await verifyJwtSignature(idToken, jwks);
      if (!signatureValid) {
        logOidcError('ID token signature verification failed');
        return null;
      }
    } else if (!getAuthSettings().allowUnsignedIdToken) {
      logOidcError('Provider has no jwksUri; refusing unverified ID token (set allowUnsignedIdToken to override)');
      return null;
    }

    const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));

    if (expectedIssuer) {
      const normalizedExpected = expectedIssuer.replace(/\/$/, '');
      const normalizedActual = (payload.iss || '').replace(/\/$/, '');
      if (normalizedActual !== normalizedExpected) {
        logOidcError('Issuer mismatch', { expected: normalizedExpected, got: normalizedActual });
        return null;
      }
    }

    if (expectedAudience) {
      const aud = payload.aud;
      const audArray = Array.isArray(aud) ? aud : [aud];
      if (!audArray.includes(expectedAudience)) {
        logOidcError('Audience mismatch', { expected: expectedAudience, got: aud });
        return null;
      }

      if (audArray.length > 1 && payload.azp !== expectedAudience) {
        logOidcError('Authorized party (azp) mismatch for a token with multiple audiences');
        return null;
      }
    }

    if (typeof payload.nonce !== 'string' || typeof expectedNonce !== 'string' ||
        payload.nonce.length !== expectedNonce.length ||
        !crypto.timingSafeEqual(Buffer.from(payload.nonce), Buffer.from(expectedNonce))) {
      logOidcError('Nonce mismatch');
      return null;
    }

    if (payload.exp && payload.exp * 1000 < Date.now() - ID_TOKEN_CLOCK_SKEW_MS) {
      logOidcError('ID token expired');
      return null;
    }

    if (payload.nbf && payload.nbf * 1000 > Date.now() + ID_TOKEN_CLOCK_SKEW_MS) {
      logOidcError('ID token not yet valid (nbf)');
      return null;
    }

    if (payload.iat && payload.iat * 1000 < Date.now() - getIdTokenMaxAgeMs()) {
      logOidcError('ID token too old');
      return null;
    }

    if (payload.iat && payload.iat * 1000 > Date.now() + ID_TOKEN_CLOCK_SKEW_MS) {
      logOidcError('ID token issued in the future');
      return null;
    }

    if (!payload.sub) {
      logOidcError('ID token missing required sub claim');
      return null;
    }

    return {
      sub: payload.sub,
      email: payload.email,
      email_verified: payload.email_verified,
      name: payload.name || payload.preferred_username,
      preferred_username: payload.preferred_username,
      picture: payload.picture
    };
  } catch {
    return null;
  }
}

export async function processOidcCallback(
  providerId: string,
  code: string,
  state: string,
  ipAddress: string,
  userAgent: string,
  currentUserToken?: string | null
): Promise<{
  success: boolean;
  userId?: string;
  sessionToken?: string;
  error?: string;
  isNewUser?: boolean;
  isLinked?: boolean;
  message?: string;
  postLoginRedirect?: string;
}> {
  const result = await exchangeCodeForTokens(providerId, code, state);
  if (!result) {
    return { success: false, error: 'Failed to exchange code for tokens' };
  }

  const { tokens, userInfo, linkUserId, postLoginRedirect } = result;
  const provider = db.getOidcProvider(providerId);
  if (!provider) {
    return { success: false, error: 'Provider not found' };
  }

  const existingLink = db.getOidcLinkByProvider(provider.name, userInfo.sub);

  if (existingLink) {
    const encryptedAccess = tokens.access_token ? await encryptSecret(tokens.access_token) : null;
    const encryptedRefresh = tokens.refresh_token ? await encryptSecret(tokens.refresh_token) : null;
    const expiresAt = tokens.expires_in
      ? new Date(Date.now() + tokens.expires_in * 1000).toISOString()
      : null;

    db.updateOidcLinkTokens(existingLink.id, encryptedAccess, encryptedRefresh, expiresAt);

    const user = db.getUserById(existingLink.userId);
    if (user) {
      user.lastLogin = new Date().toISOString();
      user.updatedAt = new Date().toISOString();
      db.updateUser(user);
    }

    const sessionToken = await createUserSessionToken(existingLink.userId, ipAddress, userAgent);

    db.logAuthEvent('oidc_login', existingLink.userId, ipAddress, { provider: provider.name, providerUserId: userInfo.sub });
    return { success: true, userId: existingLink.userId, sessionToken, isNewUser: false, postLoginRedirect };
  }

  if (linkUserId) {
    if (!currentUserToken) {
      return { success: false, error: 'Authentication required for account linking' };
    }
    const currentUser = await validateUserSessionToken(currentUserToken);
    if (!currentUser || currentUser.id !== linkUserId) {
      return { success: false, error: 'Session expired or invalid for account linking' };
    }
    if (userInfo.email_verified && userInfo.email && currentUser.email) {
      if (userInfo.email.toLowerCase().trim() !== currentUser.email.toLowerCase().trim()) {
        return { success: false, error: 'The provider email does not match your account email' };
      }
    }

    const user = db.getUserById(linkUserId);
    if (!user) {
      return { success: false, error: 'User not found for linking' };
    }

    const encryptedAccess = tokens.access_token ? await encryptSecret(tokens.access_token) : null;
    const encryptedRefresh = tokens.refresh_token ? await encryptSecret(tokens.refresh_token) : null;
    const expiresAt = tokens.expires_in
      ? new Date(Date.now() + tokens.expires_in * 1000).toISOString()
      : null;

    db.createOidcLink({
      id: crypto.randomUUID(),
      userId: linkUserId,
      provider: provider.name,
      providerUserId: userInfo.sub,
      providerEmail: userInfo.email || null,
      accessTokenEncrypted: encryptedAccess,
      refreshTokenEncrypted: encryptedRefresh,
      tokenExpiresAt: expiresAt,
      createdAt: new Date().toISOString()
    });

    db.logAuthEvent('oidc_link', linkUserId, ipAddress, { provider: provider.name, providerUserId: userInfo.sub });
    return { success: true, userId: linkUserId, isNewUser: false, isLinked: true, message: `Successfully linked ${provider.name} account`, postLoginRedirect };
  }

  const authSettings = getAuthSettings();
  let existingUser: db.User | null = null;

  if (authSettings.oidcEmailMatching && userInfo.email && userInfo.email_verified) {
    const candidate = db.getUserByEmail(userInfo.email.toLowerCase().trim());
    if (candidate && candidate.emailVerified) existingUser = candidate;
  }

  if (existingUser) {
    const encryptedAccess = tokens.access_token ? await encryptSecret(tokens.access_token) : null;
    const encryptedRefresh = tokens.refresh_token ? await encryptSecret(tokens.refresh_token) : null;
    const expiresAt = tokens.expires_in
      ? new Date(Date.now() + tokens.expires_in * 1000).toISOString()
      : null;

    db.createOidcLink({
      id: crypto.randomUUID(),
      userId: existingUser.id,
      provider: provider.name,
      providerUserId: userInfo.sub,
      providerEmail: userInfo.email || null,
      accessTokenEncrypted: encryptedAccess,
      refreshTokenEncrypted: encryptedRefresh,
      tokenExpiresAt: expiresAt,
      createdAt: new Date().toISOString()
    });

    existingUser.lastLogin = new Date().toISOString();
    existingUser.updatedAt = new Date().toISOString();
    db.updateUser(existingUser);

    const sessionToken = await createUserSessionToken(existingUser.id, ipAddress, userAgent);
    db.logAuthEvent('oidc_login_email_match', existingUser.id, ipAddress, { provider: provider.name, providerUserId: userInfo.sub, matchedEmail: userInfo.email });
    return { success: true, userId: existingUser.id, sessionToken, isNewUser: false, postLoginRedirect };
  }

  if (authSettings.authMode === 'closed') {
    return { success: false, error: 'Registration is currently closed', postLoginRedirect };
  }
  if (authSettings.authMode === 'invite_only') {
    return { success: false, error: 'Registration requires an invitation', postLoginRedirect };
  }

  const normalizedEmail = userInfo.email ? userInfo.email.toLowerCase().trim() : null;
  if (normalizedEmail && db.getUserByEmail(normalizedEmail)) {
    db.logAuthEvent('oidc_login_email_conflict', null, ipAddress, { provider: provider.name, providerUserId: userInfo.sub });
    return { success: false, error: 'An account with this email already exists. Sign in with your password, then link this provider from your profile.', postLoginRedirect };
  }

  const userId = crypto.randomUUID();
  const now = new Date().toISOString();

  const newUser: db.User = {
    id: userId,
    email: userInfo.email || null,
    emailVerified: userInfo.email_verified || false,
    displayName: userInfo.name || userInfo.preferred_username || null,
    avatarUrl: userInfo.picture || null,
    passwordHash: null,
    role: 'user',
    createdAt: now,
    updatedAt: now,
    lastLogin: now,
    isActive: true,
    failedLoginAttempts: 0,
    lockedUntil: null,
    totpSecret: null,
    totpEnabled: false,
    totpBackupCodes: null,
    pendingEmail: null,
    pendingEmailToken: null
  };

  const { promoted } = db.createUserAtomic(newUser);
  if (promoted) {
    newUser.role = 'admin';
    newUser.emailVerified = true;
    db.updateUser(newUser);
  } else if (getAuthSettings().authMode === 'approval') {
    newUser.isActive = false;
    db.updateUser(newUser);
    db.setPendingApproval(userId, true);
  }

  const encryptedAccess = tokens.access_token ? await encryptSecret(tokens.access_token) : null;
  const encryptedRefresh = tokens.refresh_token ? await encryptSecret(tokens.refresh_token) : null;
  const expiresAt = tokens.expires_in
    ? new Date(Date.now() + tokens.expires_in * 1000).toISOString()
    : null;

  db.createOidcLink({
    id: crypto.randomUUID(),
    userId,
    provider: provider.name,
    providerUserId: userInfo.sub,
    providerEmail: userInfo.email || null,
    accessTokenEncrypted: encryptedAccess,
    refreshTokenEncrypted: encryptedRefresh,
    tokenExpiresAt: expiresAt,
    createdAt: now
  });

  if (db.isPendingApproval(userId)) {
    db.logAuthEvent('oidc_register', userId, ipAddress, { provider: provider.name, providerUserId: userInfo.sub, role: newUser.role, promoted, pendingApproval: true });
    return { success: false, error: "Your account was created and is waiting for administrator approval." } as any;
  }
  const sessionToken = await createUserSessionToken(userId, ipAddress, userAgent);

  db.logAuthEvent('oidc_register', userId, ipAddress, { provider: provider.name, providerUserId: userInfo.sub, role: newUser.role, promoted });
  return { success: true, userId, sessionToken, isNewUser: true, postLoginRedirect };
}

const MAX_SESSIONS_PER_USER = 10;

async function createUserSessionToken(
  userId: string,
  ipAddress: string,
  userAgent: string
): Promise<string> {
  const token = generateSecureToken(32);
  const tokenHash = await hashToken(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);

  const existing = db.getSessionsByUserId(userId);
  if (existing.length >= MAX_SESSIONS_PER_USER) {
    const oldest = existing.slice(MAX_SESSIONS_PER_USER - 1);
    for (const s of oldest) db.deleteSession(s.id);
  }

  db.createUserSession({
    id: crypto.randomUUID(),
    userId,
    tokenHash,
    ipAddress,
    userAgent: userAgent?.substring(0, 500) || null,
    expiresAt: expiresAt.toISOString(),
    createdAt: now.toISOString()
  });

  return token;
}

export async function hashToken(token: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(token);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

export function generateSecureToken(bytes: number = 32): string {
  const array = new Uint8Array(bytes);
  crypto.getRandomValues(array);
  return Array.from(array, b => b.toString(16).padStart(2, '0')).join('');
}

export async function validateUserSessionToken(
  token: string,
  currentIP?: string,
  _currentUserAgent?: string
): Promise<db.User | null> {
  const tokenHash = await hashToken(token);
  const session = db.getSessionByTokenHash(tokenHash);

  if (!session) return null;

  if (new Date(session.expiresAt) < new Date()) {
    db.deleteSession(session.id);
    return null;
  }

  const user = db.getUserById(session.userId);
  if (!user || !user.isActive) return null;

  if (currentIP && session.ipAddress && session.ipAddress !== currentIP) {
    db.logAuthEvent('session_ip_change', session.userId, currentIP, {
      originalIP: session.ipAddress,
      newIP: currentIP,
      sessionId: session.id
    });
  }

  return user;
}

export async function refreshOidcTokens(linkId: string): Promise<{
  success: boolean;
  accessToken?: string;
  error?: string;
}> {
  const link = db.getOidcLinkById(linkId);
  if (!link || !link.refreshTokenEncrypted) {
    return { success: false, error: 'No refresh token available' };
  }

  const provider = db.getOidcProviderByName(link.provider);
  if (!provider) {
    return { success: false, error: 'Provider not found' };
  }

  let tokenUrl = provider.tokenUrl;
  if (!tokenUrl && provider.issuerUrl) {
    const discovery = await discoverOidcEndpoints(provider.issuerUrl);
    if (discovery) {
      tokenUrl = discovery.token_endpoint;
    }
  }

  if (!tokenUrl) {
    return { success: false, error: 'No token endpoint configured for provider' };
  }

  let refreshToken: string;
  try {
    refreshToken = await decryptSecret(link.refreshTokenEncrypted);
  } catch {
    return { success: false, error: 'Failed to decrypt refresh token' };
  }

  let clientSecret: string | null = null;
  if (provider.clientSecretEncrypted) {
    try {
      clientSecret = await decryptSecret(provider.clientSecretEncrypted);
    } catch {
      return { success: false, error: 'Failed to decrypt client secret' };
    }
  }

  try {
    const params = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: provider.clientId
    });

    if (clientSecret) {
      params.set('client_secret', clientSecret);
    }

    const tokenRes = await fetch(tokenUrl, {
      signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS),
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString()
    });

    if (!tokenRes.ok) {
      const errText = await tokenRes.text();
      logOidcError('Token refresh failed', errText.substring(0, 200).replace(/access_token[^&]*/gi, 'access_token=[REDACTED]').replace(/refresh_token[^&]*/gi, 'refresh_token=[REDACTED]'));
      return { success: false, error: 'Token refresh failed' };
    }

    const tokens = await tokenRes.json();

    const encryptedAccess = tokens.access_token ? await encryptSecret(tokens.access_token) : null;
    const encryptedRefresh = tokens.refresh_token ? await encryptSecret(tokens.refresh_token) : link.refreshTokenEncrypted;
    const expiresAt = tokens.expires_in
      ? new Date(Date.now() + tokens.expires_in * 1000).toISOString()
      : null;

    db.updateOidcLinkTokens(link.id, encryptedAccess, encryptedRefresh, expiresAt);

    return { success: true, accessToken: tokens.access_token };
  } catch (e: any) {
    logOidcError('Token refresh error', e);
    return { success: false, error: 'Token refresh error' };
  }
}

export async function revokeUserOidcTokens(userId: string): Promise<void> {
  const links = db.getOidcLinksByUser(userId);
  for (const link of links) {
    try {
      const provider = db.getOidcProviderByName(link.provider);
      if (!provider) continue;

      let revocationUrl: string | undefined;
      if (provider.issuerUrl) {
        const discovery = await discoverOidcEndpoints(provider.issuerUrl);
        revocationUrl = discovery?.revocation_endpoint ?? undefined;
      }
      if (!revocationUrl) continue;

      let clientSecret: string | null = null;
      if (provider.clientSecretEncrypted) {
        try { clientSecret = await decryptSecret(provider.clientSecretEncrypted); } catch { continue; }
      }

      const tokensToRevoke: { token: string; hint: string }[] = [];

      if (link.accessTokenEncrypted) {
        try {
          const accessToken = await decryptSecret(link.accessTokenEncrypted);
          tokensToRevoke.push({ token: accessToken, hint: 'access_token' });
        } catch {}
      }
      if (link.refreshTokenEncrypted) {
        try {
          const refreshToken = await decryptSecret(link.refreshTokenEncrypted);
          tokensToRevoke.push({ token: refreshToken, hint: 'refresh_token' });
        } catch {}
      }

      for (const { token, hint } of tokensToRevoke) {
        try {
          const params = new URLSearchParams({
            token,
            token_type_hint: hint,
            client_id: provider.clientId
          });
          if (clientSecret) params.set('client_secret', clientSecret);

          await fetch(revocationUrl, {
      signal: AbortSignal.timeout(OIDC_FETCH_TIMEOUT_MS),
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: params.toString()
          });
        } catch (e: any) {
          logOidcError(`Token revocation failed for provider ${link.provider}`, e);
        }
      }

      db.updateOidcLinkTokens(link.id, null, null, null);
    } catch (e: any) {
      logOidcError(`Failed to revoke tokens for OIDC link ${link.id}`, e);
    }
  }
}

export interface AuthSettings {
  authMode: 'open' | 'approval' | 'oidc_only' | 'invite_only' | 'closed';
  allowGuestRoomCreation: boolean;
  allowGuestRoomJoin: boolean;
  allowRoomCreatorGuestSetting: boolean;
  oidcEmailMatching: boolean;
  requireEmailVerification: boolean;
  allowMagicLinkLogin: boolean;
  shareButtonEnabled: boolean;
  productionMode: boolean;
  idTokenMaxAgeHours: number;
  emailRateLimitWindowSeconds: number;
  emailRateLimitMaxAttempts: number;
  allowUnsignedIdToken: boolean;
}

export function getAuthSettings(): AuthSettings {
  const defaults: AuthSettings = {
    authMode: 'open',
    allowGuestRoomCreation: true,
    allowGuestRoomJoin: true,
    allowRoomCreatorGuestSetting: true,
    oidcEmailMatching: false,
    requireEmailVerification: false,
    allowMagicLinkLogin: true,
    shareButtonEnabled: true,
    productionMode: false,
    idTokenMaxAgeHours: 0.167,
    emailRateLimitWindowSeconds: 300,
    emailRateLimitMaxAttempts: 3,
    allowUnsignedIdToken: false
  };

  try {
    const stored = db.getSetting('authSettings');
    if (stored) {
      const merged = { ...defaults, ...JSON.parse(stored) };
      if ((merged as any).authMode === 'registration') merged.authMode = 'open';
      return merged;
    }
  } catch (e: any) {
    console.error('[OIDC] Failed to parse auth settings:', e.message);
  }

  return defaults;
}

const AUTH_MODES: AuthSettings['authMode'][] = ['open', 'approval', 'oidc_only', 'invite_only', 'closed'];

export function saveAuthSettings(settings: Partial<AuthSettings>): { success: boolean; error?: string } {
  const current = getAuthSettings();
  const next: any = { ...current };
  const input: any = settings && typeof settings === 'object' ? settings : {};
  for (const key of Object.keys(current) as (keyof AuthSettings)[]) {
    if (!(key in input)) continue;
    const v = input[key];
    if (key === 'authMode') {
      if (!AUTH_MODES.includes(v)) return { success: false, error: "Invalid authMode" };
      next.authMode = v;
    } else if (typeof current[key] === 'boolean') {
      if (typeof v !== 'boolean') return { success: false, error: `Invalid value for ${key}` };
      next[key] = v;
    } else if (typeof current[key] === 'number') {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return { success: false, error: `Invalid value for ${key}` };
      next[key] = v;
    }
  }
  db.setSetting('authSettings', JSON.stringify(next));
  return { success: true };
}

function getIdTokenMaxAgeMs(): number {
  const settings = getAuthSettings();
  return settings.idTokenMaxAgeHours * 60 * 60 * 1000;
}

function sanitizeIconUrl(url: string | null): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') return url;
    return null;
  } catch {
    return null;
  }
}

export function getActiveProviders(): { id: string; name: string; iconUrl: string | null }[] {
  return db.listActiveOidcProviders().map(p => ({
    id: p.id,
    name: p.name,
    iconUrl: sanitizeIconUrl(p.iconUrl)
  }));
}

export function getSessionCookie(name: string, value: string, maxAge: number = 2592000, secure = false): string {
  const settings = getAuthSettings();
  if (settings.productionMode) {
    return `__Host-${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Secure; Partitioned; Max-Age=${maxAge}`;
  }
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict${secure ? '; Secure' : ''}; Max-Age=${maxAge}`;
}

export function getClearCookie(name: string, secure = false): string {
  const settings = getAuthSettings();
  if (settings.productionMode) {
    return `__Host-${name}=; Path=/; HttpOnly; SameSite=Strict; Secure; Partitioned; Max-Age=0`;
  }
  return `${name}=; Path=/; HttpOnly; SameSite=Strict${secure ? '; Secure' : ''}; Max-Age=0`;
}

export function getSessionCookieName(baseName: string): string {
  const settings = getAuthSettings();
  return settings.productionMode ? `__Host-${baseName}` : baseName;
}

function cleanupOldestCsrfTokens(): void {
  const count = db.countCsrfTokens();
  if (count <= MAX_CSRF_TOKENS) return;
  db.deleteOldestCsrfTokens(count - MAX_CSRF_TOKENS + 100);
}

export function generateCsrfToken(bindTo?: string | null): string {
  cleanupOldestCsrfTokens();

  const token = generateSecureToken(32);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + CSRF_TOKEN_TTL_MS);

  db.createCsrfToken({
    token: hashTokenSync(token),
    used: false,
    createdAt: now.toISOString(),
    expiresAt: expiresAt.toISOString(),
    boundTo: bindTo ? hashTokenSync(bindTo) : null
  });

  return token;
}

export function generateBoundCsrfToken(): string {
  const token = generateSecureToken(32);
  cleanupOldestCsrfTokens();
  const now = new Date();
  db.createCsrfToken({
    token: hashTokenSync(token),
    used: false,
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + CSRF_TOKEN_TTL_MS).toISOString(),
    boundTo: hashTokenSync(token)
  });
  return token;
}

export function validateCsrfToken(token: string, cookieValue?: string | null): boolean {
  if (!token) return false;

  const tokenHash = hashTokenSync(token);
  const data = db.getCsrfToken(tokenHash);
  if (!data) return false;

  if (new Date(data.expiresAt) < new Date()) {
    db.deleteCsrfToken(tokenHash);
    return false;
  }

  if (data.boundTo) {
    if (!cookieValue) return false;
    const presented = Buffer.from(hashTokenSync(cookieValue));
    const expected = Buffer.from(data.boundTo);
    if (presented.length !== expected.length || !crypto.timingSafeEqual(presented, expected)) return false;
  }

  return true;
}

export function isCsrfTokenBound(token: string): boolean {
  if (!token) return false;
  const data = db.getCsrfToken(hashTokenSync(token));
  return !!data && !!data.boundTo;
}

export function getCsrfCookie(token: string, secure = false): string {
  const settings = getAuthSettings();
  const isSecure = settings.productionMode || secure ? '; Secure' : '';
  return `csrf_token=${token}; Path=/; HttpOnly; SameSite=Strict${isSecure}; Max-Age=3600`;
}

export function validateRedirectUrl(redirectUrl: string | null, baseUrl: string): string {
  if (!redirectUrl) {
    return '/';
  }

  for (let i = 0; i < redirectUrl.length; i++) {
    const c = redirectUrl.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return '/';
  }

  const original = redirectUrl.trim();
  const sanitized = original.toLowerCase();

  const dangerousSchemes = ['javascript:', 'data:', 'vbscript:', 'file:', 'blob:'];
  for (const scheme of dangerousSchemes) {
    if (sanitized.startsWith(scheme)) {
      return '/';
    }
  }

  if (original.includes('\\')) return '/';

  let base: URL;
  try { base = new URL(baseUrl); } catch { return '/'; }

  try {
    const url = new URL(original, base);
    if (url.origin !== base.origin) return '/';
    if (url.pathname.includes('..')) return '/';
    if (!isSafeRedirectPath(url.pathname)) return '/';
    return url.pathname + url.search + url.hash;
  } catch {
    return '/';
  }
}

function isSafeRedirectPath(path: string): boolean {
  const p = path.toLowerCase();
  if (p.startsWith('/api/') || p === '/api' || p.startsWith('/ws/')) return false;
  return true;
}
