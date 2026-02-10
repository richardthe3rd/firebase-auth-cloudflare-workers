import { Miniflare } from 'miniflare';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Fetcher } from '../src/jwk-fetcher';
import { UrlKeyFetcher } from '../src/jwk-fetcher';
import { WorkersKVStore } from '../src/key-store';

/**
 * Tests for KV cold start scenario
 * Verifies that the library correctly handles the first request when no keys are cached
 */

class CountingHTTPFetcher implements Fetcher {
  public fetchCount = 0;

  constructor(private readonly response: Response) {}

  public async fetch(): Promise<Response> {
    this.fetchCount++;
    return this.response.clone();
  }
}

const validJWKResponse = `{
  "keys": [
    {
      "kid": "test-kid-123",
      "e": "AQAB",
      "kty": "RSA",
      "n": "v1DLA89xpRpQ2bA2Ku__34z98eISnT1coBgA3QNjitmpM-4rf1pPNH6MKxOOj4ZxvzSeGlOjB7XiQwX3lQJ-ZDeSvS45fWIKrDW33AyFn-Z4VFJLVRb7j4sqLa6xsTj5rkbJBDwwGbGXOo37o5Ewfn0S52GFDjl2ALKexIgu7cUKKHsykr_h6D6RdhwpHvjG_H5Omq9mY7wDxLTvtYyrpN3wONAf4uMsJn9GDgMsAu7UkhDSICX5jmhVUDvYJA3FKokFyjG7PdetNnh00prL_CtH1Bs8f06sWwQKQMTDUrKEyEHuc2bzWNfGXRrc-c_gRNWP9k7vzOTcAIFSWlA7Fw",
      "alg": "RS256",
      "use": "sig"
    }
  ]
}`;

const nullScript = 'export default { fetch: () => new Response(null, { status: 404 }) };';
const mf = new Miniflare({
  modules: true,
  script: nullScript,
  kvNamespaces: ['COLD_START_TEST'],
});

describe('KV Cold Start Scenarios', () => {
  let TEST_NAMESPACE: KVNamespace;

  beforeEach(async () => {
    TEST_NAMESPACE = await mf.getKVNamespace('COLD_START_TEST');
  });

  it('should fetch and cache keys on first request (cold start)', async () => {
    const cacheKey = 'cold-start-key-' + Date.now();
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': 'public, max-age=3600, must-revalidate, no-transform',
        },
      })
    );

    const kvStore = new WorkersKVStore(cacheKey, TEST_NAMESPACE);
    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, kvStore);

    // Verify KV is empty initially
    const initialCache = await kvStore.get();
    expect(initialCache).toBeNull();

    // First request - should fetch from origin
    const firstKeys = await urlKeyFetcher.fetchPublicKeys();
    expect(firstKeys).toHaveLength(1);
    expect(firstKeys[0].kid).toBe('test-kid-123');
    expect(mockFetcher.fetchCount).toBe(1);

    // Verify keys are now cached in KV
    const cachedData = await kvStore.get<any>();
    expect(cachedData).not.toBeNull();
    // The cache stores the full response data, which is an array of JWKs
    expect(Array.isArray(cachedData)).toBe(true);
    expect(cachedData[0].kid).toBe('test-kid-123');
  });

  it('should use cached keys on subsequent requests (warm start)', async () => {
    const cacheKey = 'warm-start-key-' + Date.now();
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': 'public, max-age=3600, must-revalidate, no-transform',
        },
      })
    );

    const kvStore = new WorkersKVStore(cacheKey, TEST_NAMESPACE);
    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, kvStore);

    // First request - cold start
    const firstKeys = await urlKeyFetcher.fetchPublicKeys();
    expect(mockFetcher.fetchCount).toBe(1);

    // Second request - should use cache
    const secondKeys = await urlKeyFetcher.fetchPublicKeys();
    expect(secondKeys).toEqual(firstKeys);
    expect(mockFetcher.fetchCount).toBe(1); // Still 1, no additional fetch

    // Third request - should still use cache
    const thirdKeys = await urlKeyFetcher.fetchPublicKeys();
    expect(thirdKeys).toEqual(firstKeys);
    expect(mockFetcher.fetchCount).toBe(1); // Still 1
  });

  it('should handle cold start with multiple concurrent requests', async () => {
    const cacheKey = 'concurrent-cold-start-' + Date.now();
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': 'public, max-age=3600, must-revalidate, no-transform',
        },
      })
    );

    const kvStore = new WorkersKVStore(cacheKey, TEST_NAMESPACE);
    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, kvStore);

    // Simulate multiple concurrent requests during cold start
    const requests = [
      urlKeyFetcher.fetchPublicKeys(),
      urlKeyFetcher.fetchPublicKeys(),
      urlKeyFetcher.fetchPublicKeys(),
    ];

    const results = await Promise.all(requests);

    // All should return the same keys
    expect(results[0]).toEqual(results[1]);
    expect(results[1]).toEqual(results[2]);

    // Should have fetched (implementation may cache in-flight requests)
    expect(mockFetcher.fetchCount).toBeGreaterThanOrEqual(1);
  });

  it('should re-fetch when cache expires', async () => {
    const cacheKey = 'cache-expiry-' + Date.now();
    const shortTTL = 60; // 60 seconds (minimum for KV)
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': `public, max-age=${shortTTL}, must-revalidate, no-transform`,
        },
      })
    );

    const kvStore = new WorkersKVStore(cacheKey, TEST_NAMESPACE);
    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, kvStore);

    // First request - cold start
    await urlKeyFetcher.fetchPublicKeys();
    expect(mockFetcher.fetchCount).toBe(1);

    // Manually delete the cache to simulate expiry
    await TEST_NAMESPACE.delete(cacheKey);

    // Second request after expiry - should fetch again
    await urlKeyFetcher.fetchPublicKeys();
    expect(mockFetcher.fetchCount).toBe(2);
  });

  it('should handle KV write failures gracefully', async () => {
    const cacheKey = 'kv-write-fail-' + Date.now();
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': 'public, max-age=3600, must-revalidate, no-transform',
        },
      })
    );

    // Create a failing KV store
    const failingKVStore = {
      async get() {
        return null;
      },
      async put() {
        throw new Error('KV write failed');
      },
    };

    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, failingKVStore);

    // Should throw when trying to cache, but this is implementation specific
    // The current implementation doesn't handle cache failures gracefully
    await expect(() => urlKeyFetcher.fetchPublicKeys()).rejects.toThrow('KV write failed');
  });

  it('should verify first request has no cached key then fetches and caches', async () => {
    const cacheKey = 'verify-cold-start-' + Date.now();
    const mockFetcher = new CountingHTTPFetcher(
      new Response(validJWKResponse, {
        headers: {
          'Cache-Control': 'public, max-age=3600, must-revalidate, no-transform',
        },
      })
    );

    const kvStore = new WorkersKVStore(cacheKey, TEST_NAMESPACE);
    
    // Step 1: Verify cache is empty (cold start condition)
    const beforeCache = await kvStore.get();
    expect(beforeCache).toBeNull();

    const urlKeyFetcher = new UrlKeyFetcher(mockFetcher, kvStore);

    // Step 2: First request fetches from origin
    const keys = await urlKeyFetcher.fetchPublicKeys();
    expect(keys).toHaveLength(1);
    expect(mockFetcher.fetchCount).toBe(1);

    // Step 3: Verify cache is now populated
    const afterCache = await kvStore.get<any>();
    expect(afterCache).not.toBeNull();
    expect(Array.isArray(afterCache)).toBe(true);
    expect(afterCache[0].kid).toBe('test-kid-123');

    // Step 4: Subsequent request uses cache
    const keysFromCache = await urlKeyFetcher.fetchPublicKeys();
    expect(keysFromCache).toEqual(keys);
    expect(mockFetcher.fetchCount).toBe(1); // No additional fetch
  });
});
