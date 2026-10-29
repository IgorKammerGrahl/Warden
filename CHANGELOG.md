# Changelog

## Unreleased

### Security

> **DRAFT**: placeholder wording; the maintainer writes the final text.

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
