# docs/ref — the specification this project implements, and notes on reading it

## `draft-niyikiza-oauth-attenuating-agent-tokens-01.txt`

*Attenuating Authorization Tokens for Agentic Delegation Chains*, N. A. Niyikiza
(Tenuo), Internet-Draft, 15 June 2026, Standards Track, expires 17 December
2026. 66 pages.

The plain-text Internet-Draft as published by the IETF, vendored verbatim and
never edited. Canonical locations:

- https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/01/
- https://www.ietf.org/archive/id/draft-niyikiza-oauth-attenuating-agent-tokens-01.txt

```
sha256  4e5fdd2f42cd3ff4570b711a0be5ff710236618e1f6926ef34030f82c3d04df5
bytes   164466
lines   3696
```

**Every `§x.y` citation anywhere in this repository resolves against this file**,
never against a quotation copied into one of our own documents. That rule is not
decoration: ADR 0001 was first written against a quotation and acquired four
errors, which is recorded in `STATE.md` under Open decisions.

Copyright (c) 2026 IETF Trust and the persons identified as the document
authors. Redistributed in full under the IETF Trust's provisions for
Internet-Drafts (BCP 78 / RFC 5378). **This file is not covered by the
repository's Apache-2.0 license**; the license text at the repository root
applies to warden's own code and documents.

Internet-Drafts are working documents and are valid for a maximum of six months.
The draft's own Status of This Memo section says it is inappropriate to cite one
as anything other than "work in progress", and this copy is a fixed revision.
It has been superseded by -02, below.

## `draft-niyikiza-oauth-attenuating-agent-tokens-02.txt`

*Attenuating Authorization Tokens for Agentic Delegation Chains*, N. A. Niyikiza
(Tenuo), Internet-Draft, 26 October 2026, Standards Track, expires 29 April
2027. 73 pages.

The plain-text Internet-Draft as published by the IETF, fetched 2026-12-05,
vendored verbatim and never edited. Canonical locations:

- https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/02/
- https://www.ietf.org/archive/id/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt

```
sha256  a7e23c35362c1fb60018a63343f8b0fdc1ce4a8c01fbf73af4a85e7ecf79f0f2
bytes   179984
lines   4088
```

It is byte-identical to `ietf/draft-niyikiza-oauth-attenuating-agent-tokens-02.txt`
in the Tenuo repository, which was added there as the posted -02 (`ff35af17`) and
is unchanged at the commit the migration pins (`729ebc2`). The `.md` source at
that commit, which the migration was planned against, differs from this file
only in rendering (`docs/O2-MIGRATION.md` §1).

Until the migration renumbers the repository's citations (docs/PLAN-02.md, the
last step of Phase 3), a bare `§x.y` still resolves against -01 above. A citation
that names -02, as in "-02 §3.4", resolves against this file. The same copyright
and license terms apply as for -01.

## `NOTES.md`

Fourteen entries on places where draft-01 underdetermines behaviour, plus two
entries on what warden's own conformance claims rest on. Each entry's status —
accepted by the author, reported, our own record, or an open observation — is
marked in that file's header.
