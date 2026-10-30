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
