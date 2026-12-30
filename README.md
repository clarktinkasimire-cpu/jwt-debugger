# JWT Debugger

Decode, verify and sign JSON Web Tokens in the browser, using the Web Crypto API.
No token or key leaves your machine.

## Screenshots

### Verified token
![Verified token](C:\Users\DELL\OneDrive\Pictures\Screenshots\verified.png)

### Invalid signature
![Invalid signature](C:\Users\DELL\OneDrive\Pictures\Screenshots\invalid.png)

### Claims table
![Claims table](C:\Users\DELL\OneDrive\Pictures\Screenshots\claims.png)

## Features

- Colour-coded header, payload and signature
- Separate badges for **structure** (`Valid JWT` / `Invalid Format`) and **signature**
  (`Signature Verified` / `Invalid Signature`)
- HS256, HS384, HS512 (plain or Base64URL secret), RS256 and ES256 (PEM keys)
- Claims table with readable dates, expiry and not-before checks, and clock skew
- Live signing from edited JSON, with a warning for sensitive field names

## Run

Needs Node.js 20.19+ or 22.12+.

```bash
npm ci
npm run dev        # http://localhost:5173
```

## Test

```bash
npm test
npm run coverage
npm run build
```

## Structure

| File | Role |
|---|---|
| `src/jwt-core.js` | Base64URL, parsing, claim checks (pure functions) |
| `src/crypto-utils.js` | Signing and verification with `crypto.subtle` |
| `src/ui.js` | DOM wiring |
| `tests/` | RFC vectors, edge cases, tampering and time tests |

## Security decisions

- `alg: "none"` is decoded but never reported as verified.
- A PEM key is refused as an HMAC secret, which blocks RS256 to HS256 confusion.
- Base64URL decoding is strict, so a signature has only one accepted spelling.
- Token contents are written with `textContent`, never `innerHTML`.
- "Signature Verified" does not mean "accept this token". A real server must also fix the
  expected algorithm and check `exp`, `nbf`, `iss` and `aud`.

## Limitations

- This is a debugging tool. Do not paste production secrets or private keys into any web page.
- Encrypted tokens (JWE) and the `crit` header are not supported.
- PEM keys must be `PUBLIC KEY` (SPKI) or `PRIVATE KEY` (PKCS#8).
- The automated tests cover the token and crypto logic, not the interface.

## Test vectors

The signed sample is from RFC 7515 Appendix A.1 and RFC 7519 section 3.1; the unsecured one
is from RFC 7519 section 6.1. RFC 7519 Appendix A itself contains encrypted (JWE) examples,
which are out of scope.
