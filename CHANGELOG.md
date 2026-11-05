# Changelog

## Unreleased

### Breaking changes

- **`-trust-anchors` binds each key to its issuer.** Draft-02 step 3k requires
  a root token's `iss` to equal the issuer of the trust anchor whose key
  verified it, so each entry now names both. Before:

  ```json
  [{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]
  ```

  After:

  ```json
  [{"iss": "https://issuer.example.com",
    "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}]
  ```

  A file in the old format is refused at startup:

  ```
  wardend: trust anchors anchors.json: entry 0 has no "iss" and no "jwk"; a bare JWK is the draft-01 format, and draft-02 binds each key to its issuer: write [{"iss": "<issuer URI>", "jwk": {...}}]
  ```

  The same key may be listed under more than one issuer. Both pairs are
  trusted, and wardend logs a warning naming the issuers.

- **`-audience` is this enforcement point's identifier, and requiring
  `aat_aud` is `-require-pop-audience`.** Previously `-audience X` meant
  "every PoP must carry `aat_aud` X". Draft-02 separates the two: an
  `aat_aud`, when present, must identify the enforcement point by exact
  comparison with its configured identifier (§3.2, step 7d), whatever the
  policy, and requiring one is a policy of its own. `-require-pop-audience`
  defaults to on when `-audience` is set, so a deployment that passed
  `-audience` keeps requiring `aat_aud` after upgrading. A PoP whose
  `aat_aud` is not the identifier is now refused in every configuration,
  including one with no `-audience`.

  | Flags | PoP without `aat_aud` | PoP with `aat_aud` X | PoP with another `aat_aud` |
  |---|---|---|---|
  | neither | accepted | refused | refused |
  | `-audience X` | refused | accepted | refused |
  | `-audience X -require-pop-audience=false` | accepted | accepted | refused |
  | `-require-pop-audience=false` | accepted | refused | refused |
  | `-require-pop-audience=true` without `-audience` | refused at startup | | |

  The startup error:

  ```
  wardend: -require-pop-audience=true needs -audience: an aat_aud identifies this enforcement point only by exact comparison with its audience identifier (draft-02 §3.2), and none is configured; set -audience <identifier>, or drop -require-pop-audience
  ```

  A token that carries `aud` must now name this enforcement point too
  (draft-02 step 6c), by the same exact comparison with `-audience`, so with
  no `-audience` such a token is refused. The new `-require-chain-audience`,
  off by default, also refuses a chain in which no token carries `aud`.

  | Flags | Chain with no `aud` | A token with `aud` X | A token with another `aud` |
  |---|---|---|---|
  | neither | accepted | refused | refused |
  | `-audience X` | accepted | accepted | refused |
  | `-audience X -require-chain-audience` | refused | accepted | refused |
  | `-require-chain-audience` without `-audience` | refused at startup | | |

  The startup error:

  ```
  wardend: -require-chain-audience needs -audience: an aud identifies this enforcement point only by exact comparison with its audience identifier (draft-02 §3.2), and none is configured; set -audience <identifier>, or drop -require-chain-audience
  ```

  At startup wardend logs the policy in effect, for example
  `audience policy: identifier="https://tools.example.com" require_pop_aud=true require_chain_aud=false`.

- **A PoP is accepted once.** wardend now tracks the `jti` of every PoP it
  accepts, for every tool, until that PoP's `iat` leaves the tolerance window
  (draft-02 §7.3, step 7i). The same PoP presented again is refused with
  -32001 at step 7i, so a client that retries a call, for example after a
  timeout, must sign a new PoP. The `jti` is recorded only when the call is
  authorized.

  The cache is in memory and belongs to one wardend process. It is
  conformant only on a single instance; in a replicated deployment with
  side-effecting tools, it violates the MUST of §7.3. With -require-nonce, a
  proof is accepted only by the instance that issued its nonce, which prevents
  cross-instance replay in practice. The conformance statement above for
  replicated deployments still applies.

### Added

- **`-require-nonce`** (draft-02 §9.5, step 7h), off by default. Every PoP
  must carry a nonce this wardend process issued in the last 10 minutes. A PoP
  without one, or with one it no longer accepts, is refused with the new
  JSON-RPC error code **-32003**, whose `data.nonce` is a fresh nonce:

  ```json
  {"jsonrpc":"2.0","id":7,"error":{"code":-32003,"message":"warden: retry with a new PoP carrying data.nonce","data":{"stage":"verify","ref":"draft-02 §8 step 7h, §9.5","nonce":"<nonce>"}}}
  ```

  The client signs a new PoP with that value in its `nonce` claim and retries
  once. A nonce is reused across calls until it expires; it is not single-use.
  Each process issues its own, so a PoP carrying one is refused by every other
  wardend, and by this one after a restart. -32003 is used for step 7h alone;
  every other denial is still -32001, and the audit log records a 7h refusal
  as a DENY at step 7h. At startup wardend logs `nonce policy: require_nonce=<bool>`.

### Security

- **Repeated JSON member names** (76e0a76). Previously, in enforcing mode,
  warden decided on the last occurrence of a repeated member name and
  forwarded the original bytes, so an upstream that reads the first occurrence
  could act on a method, tool or argument warden had not evaluated. Now a
  repeated name in the envelope of any client message, or anywhere in the
  params of a `tools/call`, is denied at the frame stage.
- **Member names matched regardless of case** (d49e9e0). Previously, decoding
  matched names case-insensitively and kept the last match, so a spelling such
  as `METHOD`, `NAME` or `ARGUMENTS` in a JSON-RPC message, `EXP` or
  `DEL_MAX_DEPTH` in a token, `ALG` in a JOSE header, or `TOOLS` in an
  `authorization_details` entry could stand in for the member every
  case-sensitive reader sees. Now names match exactly, and any other spelling
  is an unknown member.

Both affect every earlier version. Passthrough mode is unchanged.
