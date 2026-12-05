# Draft-02 JWS test vectors

`aat-jws-vectors.json` is an unmodified copy of the draft-02 JWS vector suite
from the Tenuo repository:

| | |
|---|---|
| Source | https://github.com/tenuo-ai/tenuo |
| Commit | `729ebc26f71e2eed274ad38cf5a700fef843c153` |
| Path | `tests/vectors/aat-jws-vectors.json` |
| SHA-256 | `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b` |
| License | Apache License 2.0, copied here as `LICENSE`; attribution in `NOTICE` |

The runner (`go run ./interop/vectors`) refuses any suite whose SHA-256 differs
from the one it pins, so this copy cannot drift without a code change. To move
to a newer suite, replace the file, then update the pinned hash in `../main.go`,
this README and `docs/PLAN-02.md` in the same commit.

## Checked against later Tenuo commits

The published -02 (Appendix E.5) cites the suite on Tenuo's `main` branch
without pinning a commit. Each row below is a later commit whose copy was
checked against the pin. A matching hash means there was nothing new to vendor,
and `729ebc2` stays the reference.

| Checked | Commit | SHA-256 of `tests/vectors/aat-jws-vectors.json` | Result |
|---|---|---|---|
| 2026-12-05 | `main` at `f59489783a1c32557adcf38737829defb0ab8484` | `b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b` | byte-identical to the pinned copy; no commit since `729ebc2` touches `tests/vectors/`. Run through the runner with `-suite` pointed at that checkout: 229/0 by verdict, 223 + 6 step-only by verdict and step, results identical to `../results/729ebc2.json` (`docs/O2-MIGRATION.md` §2) |

**The private keys in this file are test keys and are public.** The `keys`
section carries the Ed25519 private seeds (`seed_hex`) of six test identities
(`control_plane`, `control_plane2`, `orchestrator`, `worker`, `worker2`,
`attacker`), published with the suite so that every vector can be reproduced.
They protect nothing and must not be used outside tests.
