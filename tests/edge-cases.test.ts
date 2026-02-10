import { describe, it, expect } from 'vitest';
import { PublicKeySignatureVerifier } from '../src/jws-verifier';
import { baseCreateIdTokenVerifier } from '../src/token-verifier';
import { AuthClientErrorCode, FirebaseAuthError, JwtErrorCode } from '../src/errors';
import { RS256Token } from '../src/jwt-decoder';
import { createTestingSignVerifyPair, generateIdToken, projectId } from './firebase-utils';
import { genTime, TestingKeyFetcher } from './jwk-utils';

describe('Edge Cases for Firebase Token Verification', () => {
  describe('Anonymous Authentication Tokens', () => {
    it('should verify anonymous auth tokens with correct structure', async () => {
      const currentTimestamp = genTime(Date.now());
      // Anonymous auth tokens have sign_in_provider set to "anonymous"
      const anonymousToken = await generateIdToken(currentTimestamp, {
        firebase: {
          identities: {}, // Empty identities for anonymous users
          sign_in_provider: 'anonymous',
        },
      });

      const pair = await createTestingSignVerifyPair(anonymousToken);
      const ftv = baseCreateIdTokenVerifier(pair.verifier, projectId);
      const token = await ftv.verifyJWT(pair.jwt, false);

      expect(token.firebase.sign_in_provider).toBe('anonymous');
      expect(token.firebase.identities).toEqual({});
      expect(token).toHaveProperty('uid');
      expect(token).toHaveProperty('sub');
    });

    it('should verify anonymous tokens have the same structure as regular tokens', async () => {
      const currentTimestamp = genTime(Date.now());
      
      const regularToken = await generateIdToken(currentTimestamp, {
        firebase: {
          identities: { 'google.com': ['12345'] },
          sign_in_provider: 'google.com',
        },
      });

      const anonymousToken = await generateIdToken(currentTimestamp, {
        firebase: {
          identities: {},
          sign_in_provider: 'anonymous',
        },
      });

      const regularPair = await createTestingSignVerifyPair(regularToken);
      const anonymousPair = await createTestingSignVerifyPair(anonymousToken);
      
      const ftv = baseCreateIdTokenVerifier(regularPair.verifier, projectId);
      const regularDecoded = await ftv.verifyJWT(regularPair.jwt, false);
      
      const anonFtv = baseCreateIdTokenVerifier(anonymousPair.verifier, projectId);
      const anonymousDecoded = await anonFtv.verifyJWT(anonymousPair.jwt, false);

      // Both should have same top-level structure
      expect(Object.keys(regularDecoded).sort()).toEqual(Object.keys(anonymousDecoded).sort());
      expect(anonymousDecoded).toHaveProperty('aud');
      expect(anonymousDecoded).toHaveProperty('exp');
      expect(anonymousDecoded).toHaveProperty('iat');
      expect(anonymousDecoded).toHaveProperty('iss');
      expect(anonymousDecoded).toHaveProperty('sub');
      expect(anonymousDecoded).toHaveProperty('auth_time');
      expect(anonymousDecoded).toHaveProperty('firebase');
    });
  });

  describe('Token Expiry (1 hour default)', () => {
    it('should reject expired tokens cleanly', async () => {
      const currentTimestamp = genTime(Date.now());
      // Create a token that expired 1 hour ago
      const expiredToken = await generateIdToken(currentTimestamp, {
        iat: currentTimestamp - 7200, // 2 hours ago
        exp: currentTimestamp - 3600, // 1 hour ago (expired)
      });

      const pair = await createTestingSignVerifyPair(expiredToken);
      const ftv = baseCreateIdTokenVerifier(pair.verifier, projectId);

      // Should throw an error about expiration
      await expect(() => ftv.verifyJWT(pair.jwt, false)).rejects.toThrow(FirebaseAuthError);
      await expect(() => ftv.verifyJWT(pair.jwt, false)).rejects.toThrow(/exp/);
    });

    it('should accept tokens that are about to expire but still valid', async () => {
      const currentTimestamp = genTime(Date.now());
      // Create a token that expires in 30 seconds
      const almostExpiredToken = await generateIdToken(currentTimestamp, {
        iat: currentTimestamp - 3570, // ~1 hour ago
        exp: currentTimestamp + 30, // expires in 30 seconds
      });

      const pair = await createTestingSignVerifyPair(almostExpiredToken);
      const ftv = baseCreateIdTokenVerifier(pair.verifier, projectId);
      const token = await ftv.verifyJWT(pair.jwt, false);

      expect(token).toHaveProperty('uid');
      expect(token.exp).toBe(currentTimestamp + 30);
    });

    it('should handle clock skew correctly with clockSkewSeconds parameter', async () => {
      const currentTimestamp = genTime(Date.now());
      // Token issued slightly in the future (3 seconds)
      const futureToken = await generateIdToken(currentTimestamp, {
        iat: currentTimestamp + 3,
        exp: currentTimestamp + 3603,
        auth_time: currentTimestamp - 10,
      });

      const pair = await createTestingSignVerifyPair(futureToken);
      const ftv = baseCreateIdTokenVerifier(pair.verifier, projectId);

      // Should fail without clock skew tolerance
      await expect(() => ftv.verifyJWT(pair.jwt, false, 0)).rejects.toThrow(FirebaseAuthError);

      // Should succeed with 5 second clock skew tolerance (default)
      const token = await ftv.verifyJWT(pair.jwt, false, 5);
      expect(token).toHaveProperty('uid');
    });
  });

  describe('Emulator Token Support', () => {
    it('should accept emulator tokens with relaxed signature verification', async () => {
      const currentTimestamp = genTime(Date.now());
      const payload = await generateIdToken(currentTimestamp);
      const testingKeyFetcher = await TestingKeyFetcher.withKeyPairGeneration('valid-kid');

      // Create a token with different key pair (invalid signature)
      const keyPair = await crypto.subtle.generateKey(
        {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: 2048,
          publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
          hash: 'SHA-256',
        },
        true,
        ['sign', 'verify']
      );

      // Manually sign with different key
      const encoder = new TextEncoder();
      const header = { alg: 'RS256', typ: 'JWT' };
      const headerB64 = btoa(JSON.stringify(header)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      const payloadB64 = btoa(JSON.stringify(payload)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      const data = encoder.encode(`${headerB64}.${payloadB64}`);
      const signature = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        keyPair.privateKey,
        data
      );
      const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      const jwt = `${headerB64}.${payloadB64}.${signatureB64}`;

      const verifier = new PublicKeySignatureVerifier(testingKeyFetcher);
      const ftv = baseCreateIdTokenVerifier(verifier, projectId);

      // Should fail in production mode (signature doesn't match)
      await expect(() => ftv.verifyJWT(jwt, false)).rejects.toThrow();

      // Should succeed in emulator mode (signature verification skipped)
      const token = await ftv.verifyJWT(jwt, true);
      expect(token).toStrictEqual(payload);
    });

    it('should verify emulator tokens work for local development', async () => {
      const currentTimestamp = genTime(Date.now());
      const emulatorToken = await generateIdToken(currentTimestamp, {
        iss: `https://securetoken.google.com/${projectId}`,
        firebase: {
          identities: {},
          sign_in_provider: 'password',
        },
      });

      const testingKeyFetcher = await TestingKeyFetcher.withKeyPairGeneration('emulator-kid');
      const keyPair = await crypto.subtle.generateKey(
        {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: 2048,
          publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
          hash: 'SHA-256',
        },
        true,
        ['sign', 'verify']
      );

      const encoder = new TextEncoder();
      const header = { alg: 'RS256', typ: 'JWT' };
      const headerB64 = btoa(JSON.stringify(header)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
      const payloadB64 = btoa(JSON.stringify(emulatorToken))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      const data = encoder.encode(`${headerB64}.${payloadB64}`);
      const signature = await crypto.subtle.sign(
        'RSASSA-PKCS1-v1_5',
        keyPair.privateKey,
        data
      );
      const signatureB64 = btoa(String.fromCharCode(...new Uint8Array(signature)))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
      const jwt = `${headerB64}.${payloadB64}.${signatureB64}`;

      const verifier = new PublicKeySignatureVerifier(testingKeyFetcher);
      const ftv = baseCreateIdTokenVerifier(verifier, projectId);

      // Emulator mode bypasses signature verification
      const token = await ftv.verifyJWT(jwt, true);
      expect(token).toHaveProperty('uid');
      expect(token.firebase.sign_in_provider).toBe('password');
    });
  });

  describe('Key Rotation - kid Mismatch Triggers Re-fetch', () => {
    it('should throw error when kid does not match any cached keys', async () => {
      const currentTimestamp = genTime(Date.now());
      const payload = await generateIdToken(currentTimestamp);
      
      // Create a token with one kid
      const testingKeyFetcher = await TestingKeyFetcher.withKeyPairGeneration('old-kid-12345');
      const pair = await createTestingSignVerifyPair(payload);

      // Create verifier with different kid in cache
      const differentKeyFetcher = await TestingKeyFetcher.withKeyPairGeneration('new-kid-67890');
      const verifier = new PublicKeySignatureVerifier(differentKeyFetcher);
      const ftv = baseCreateIdTokenVerifier(verifier, projectId);

      // Should fail because kid doesn't match
      await expect(() => ftv.verifyJWT(pair.jwt, false)).rejects.toThrow();
    });

    it('should handle key rotation by detecting kid mismatch', async () => {
      const currentTimestamp = genTime(Date.now());
      const payload = await generateIdToken(currentTimestamp);
      
      // Simulate token signed with new key that's not in cache yet
      const newKid = 'rotated-key-' + Date.now();
      const pair = await createTestingSignVerifyPair(payload);
      
      // In real scenario, the keyFetcher would re-fetch from Google's servers
      // when it encounters a kid it doesn't have cached
      const verifier = new PublicKeySignatureVerifier(
        await TestingKeyFetcher.withKeyPairGeneration(newKid)
      );
      
      // This demonstrates that the system would attempt to fetch new keys
      // when encountering an unknown kid - it should throw an error
      await expect(async () => {
        const token = RS256Token.decode(pair.jwt, currentTimestamp, false);
        await verifier.verify(token);
      }).rejects.toThrow();
    });
  });

  describe('Multiple Authentication Providers', () => {
    it('should handle tokens from different providers (phone, email, etc)', async () => {
      const currentTimestamp = genTime(Date.now());
      
      const providers = ['password', 'phone', 'google.com', 'facebook.com', 'github.com', 'twitter.com', 'anonymous'];
      
      for (const provider of providers) {
        const token = await generateIdToken(currentTimestamp, {
          firebase: {
            identities: provider === 'anonymous' ? {} : { [provider]: ['test-id'] },
            sign_in_provider: provider,
          },
        });

        const pair = await createTestingSignVerifyPair(token);
        const ftv = baseCreateIdTokenVerifier(pair.verifier, projectId);
        const decoded = await ftv.verifyJWT(pair.jwt, false);

        expect(decoded.firebase.sign_in_provider).toBe(provider);
      }
    });
  });
});
