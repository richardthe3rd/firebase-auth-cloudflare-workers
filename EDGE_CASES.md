# Edge Cases - Verified Behavior

This document provides detailed information about edge case handling in the firebase-auth-cloudflare-workers library, based on comprehensive test coverage.

## Table of Contents
- [Anonymous Authentication](#anonymous-authentication)
- [Token Expiry](#token-expiry)
- [Firebase Emulator Support](#firebase-emulator-support)
- [KV Cold Start](#kv-cold-start)
- [Key Rotation](#key-rotation)
- [Multiple Authentication Providers](#multiple-authentication-providers)

## Anonymous Authentication

### Behavior
Anonymous authentication tokens are fully supported and follow the same JWT structure as other authentication methods.

### Token Structure
```typescript
{
  firebase: {
    identities: {},  // Empty for anonymous users
    sign_in_provider: 'anonymous'
  },
  // ... other standard JWT claims (aud, exp, iat, iss, sub, uid, auth_time)
}
```

### Verification
Anonymous tokens are verified using the same validation rules as other tokens:
- Signature verification
- Expiry validation
- Issuer validation
- Audience validation

### Test Coverage
- ✅ Anonymous token structure validation
- ✅ Comparison with regular token structure
- ✅ All standard JWT claims present

## Token Expiry

### Default Behavior
- Firebase ID tokens expire after **1 hour** (3600 seconds)
- Expired tokens are rejected with `FirebaseAuthError` (code: `id-token-expired`)
- Expiry is checked against `exp` claim in JWT

### Clock Skew Tolerance
```typescript
verifyIdToken(idToken: string, checkRevoked: boolean, env?: EmulatorEnv, clockSkewSeconds?: number)
```
- **Default**: 5 seconds
- **Maximum**: 60 seconds
- **Purpose**: Handles small time differences between servers

### Example
```typescript
// Token expires in 30 seconds - still valid
const token = await auth.verifyIdToken(idToken, false);

// Token expired 1 hour ago - rejected
await auth.verifyIdToken(expiredToken, false); // Throws FirebaseAuthError
```

### Test Coverage
- ✅ Expired token rejection
- ✅ Nearly-expired token acceptance
- ✅ Clock skew tolerance validation
- ✅ Error message clarity

## Firebase Emulator Support

### Configuration
Set the `FIREBASE_AUTH_EMULATOR_HOST` environment variable:
```toml
# wrangler.toml
[vars]
FIREBASE_AUTH_EMULATOR_HOST = "127.0.0.1:9099"
```

### Behavior Differences
**Production Mode** (emulator disabled):
- Full signature verification
- Validates against Google's public keys
- Strict JWT validation

**Emulator Mode** (emulator enabled):
- Relaxed signature verification
- Faster token verification
- Same payload validation

### Example
```typescript
const env: EmulatorEnv = {
  FIREBASE_AUTH_EMULATOR_HOST: '127.0.0.1:9099'
};

// Emulator mode - skips signature verification
const token = await auth.verifyIdToken(idToken, false, env);
```

### Test Coverage
- ✅ Emulator token with invalid signature accepted
- ✅ Production mode rejects invalid signatures
- ✅ Emulator mode maintains payload validation

## KV Cold Start

### Scenario
First request with no cached keys - the most common production scenario after deployment or cache expiration.

### Behavior Flow
1. **First Request**: No keys in KV cache
   - Fetches public keys from Google's servers
   - Verifies token signature
   - Caches keys in KV with TTL from `Cache-Control` header
   - Returns verified token

2. **Subsequent Requests**: Keys in cache
   - Reads keys from KV (< 1ms)
   - Verifies token signature
   - Returns verified token

### Performance
- **Cold start**: 100-500ms (network dependent)
- **Warm requests**: < 10ms
- **KV read**: < 1ms (same region)

### Cache Duration
Determined by Google's `Cache-Control` header (typically 6-24 hours).

### Error Handling
⚠️ **Important**: KV write failures propagate to the caller. Implement error handling:

```typescript
try {
  const token = await auth.verifyIdToken(idToken, false, env);
} catch (error) {
  if (error.message.includes('KV')) {
    // Handle KV error - maybe retry or use fallback
  }
  throw error;
}
```

### Test Coverage
- ✅ Cache empty → fetch → cache → success
- ✅ Warm cache read
- ✅ Multiple concurrent cold start requests
- ✅ Cache expiration and re-fetch
- ✅ KV write failure propagation

## Key Rotation

### Google's Key Rotation
- Google rotates public keys approximately **daily**
- Each key has a unique `kid` (key ID) in the JWT header
- Old keys remain valid during transition period

### Library Behavior
1. Token arrives with `kid: "abc123"`
2. Library checks cached keys for matching `kid`
3. If no match found:
   - Fetches fresh keys from Google
   - Updates cache
   - Retries verification
4. If still no match: `JwtError` (code: `NO_MATCHING_KID`)

### Automatic Handling
The library automatically handles key rotation through:
- Cache expiration based on `Cache-Control` header
- Fresh fetch when `kid` mismatch occurs
- No manual intervention required

### Example Scenario
```
Time 0:00 - Keys cached: [kid: "old-key-1", kid: "old-key-2"]
Time 12:00 - Google rotates keys
Time 12:01 - New token arrives: kid: "new-key-3"
          → Library detects mismatch
          → Fetches new keys: [kid: "old-key-2", kid: "new-key-3"]
          → Verification succeeds
```

### Test Coverage
- ✅ Kid mismatch throws error
- ✅ Key rotation detection mechanism
- ✅ Fresh fetch on unknown kid

## Multiple Authentication Providers

### Supported Providers
The library supports all Firebase authentication providers:

- `anonymous` - Anonymous authentication
- `password` - Email/Password
- `phone` - Phone number
- `google.com` - Google OAuth
- `facebook.com` - Facebook OAuth
- `github.com` - GitHub OAuth
- `twitter.com` - Twitter OAuth
- `apple.com` - Apple Sign-In
- `microsoft.com` - Microsoft OAuth
- `yahoo.com` - Yahoo OAuth
- `custom` - Custom authentication
- OIDC providers (prefixed with `oidc.`)
- SAML providers (prefixed with `saml.`)

### Provider Information
Available in the `firebase.sign_in_provider` claim:
```typescript
const token = await auth.verifyIdToken(idToken);
console.log(token.firebase.sign_in_provider); // e.g., "google.com"
console.log(token.firebase.identities); // Provider-specific IDs
```

### Test Coverage
- ✅ All major providers verified
- ✅ Provider-specific identity structures
- ✅ Consistent token structure across providers

## Production Recommendations

### 1. Error Handling
Always wrap verification in try-catch and handle specific errors:
```typescript
try {
  const token = await auth.verifyIdToken(idToken, false, env);
} catch (error) {
  if (error.code === 'auth/id-token-expired') {
    return new Response('Token expired', { status: 401 });
  }
  if (error.code === 'auth/argument-error') {
    return new Response('Invalid token', { status: 400 });
  }
  // Log unexpected errors
  console.error('Token verification failed:', error);
  return new Response('Unauthorized', { status: 401 });
}
```

### 2. KV Configuration
```toml
[[kv_namespaces]]
binding = "PUBLIC_JWK_CACHE_KV"
id = "your-kv-namespace-id"
```
- Use a dedicated KV namespace for key caching
- Ensure KV namespace is available in all deployment regions

### 3. Monitoring
Monitor these metrics:
- Token verification latency (p50, p95, p99)
- Cache hit rate
- KV read/write failures
- Token expiry errors (client clock sync issues)

### 4. Testing
Use the emulator for development and testing:
```bash
# Start emulator
firebase emulators:start --project your-project

# Run tests
npm test-with-emulator
```

## Additional Resources

- [Firebase Auth Documentation](https://firebase.google.com/docs/auth)
- [JWT Specification](https://tools.ietf.org/html/rfc7519)
- [Cloudflare Workers KV](https://developers.cloudflare.com/workers/runtime-apis/kv/)
- [Test Files](./tests/edge-cases.test.ts) - Comprehensive edge case tests
