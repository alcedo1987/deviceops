# P5 M1 WP1 offline pair and catalog contract

The MR1 gate locks the five source files under proto/terminal_agent, nine tracked Go
outputs on the backend and 26 tracked outputs on the client. The latter include
the shared protected Go outputs and the desktop and Android C++ stubs. Windows
and the opt-in C++ diagnostics/tasks modules generate their outputs in build
directories. The verifier runs libprotoc 36.2 over the sorted five inputs with
include_imports and compares the descriptor set hash. It does not regenerate the
tracked Go/C++ stubs or exercise product builds.

Run scripts/proto-check.sh from this component or run
`python3 -B scripts/proto.py check` from the Monorepo root. Both use the
shared proto/proto.lock.json with its original logical role names.
The historical two-repository static gate still requires its original separate
Git roots and pair lock. It cannot certify the Monorepo commit.

    python3 -B scripts/p5_wp1_contract.py static --backend "$TERMINAL_AGENT_REPO" \
        --client "$DEVICE_AGENT_REPO" --pair-lock /path/to/pair.lock.json \
        --expected-pair-lock-sha256 APPROVED_EXTERNAL_SHA256

The external digest binds the pair lock, which binds the locally observed main
targets, approved anchors, candidates and their Git trees, the approved design
draft, the exact proto lock and descriptor digest. The locked candidates must
descend from their anchors, the anchors must descend from their recorded local
main, and tracked worktree bytes must agree with the commits. The historical
Pair CI entry point and its frozen manifest retain their previous scope.

The three WP1 documents use closed schemas:

| Document | Signed or hashed inputs |
|---|---|
| pair.lock.json | Exact two-role map with targetMain/targetMainTree, anchor/anchorTree and commit/tree. SHA-256 of the approved draft, proto lock and descriptor set. |
| support-matrix.json | Windows x64, macOS arm64 and Linux x86_64 have state candidate. Windows ARM64 has state preview-pending-closure. Every profile has admission closed. |
| release.manifest.json | Release ID, revision, offline tenant and track scope, time window, sequence, key ID, pair and matrix references, evidence index and typed artifact entries. Each reference binds an exact path, size and SHA-256. Payload, SBOM, provenance and closure are content-addressed. |

The manifest signature is a raw 64-byte Ed25519 signature over ASCII
DEVICEOPS-P5-WP1-RELEASE-MANIFEST-V1, one NUL and the exact original UTF-8
manifest bytes. Filenames and SHA-256 hex are case-sensitive. The verifier
rejects alternate path spellings, symbolic links and multiply linked files.
The support matrix constrains the draft product scope and performs no admission.
Fixture SBOM, provenance, closure and evidence are hash-bound synthetic objects.
SBOM completeness and native signature verification belong to later work.

The caller supplies trusted time, the public key and a floor snapshot
independently of the candidate catalog. The floor binds scope, sequence, digest
at that sequence and key/manifest revocations. A lower sequence, a different
digest at the same sequence or a revoked candidate is refused. The verifier
makes a read-only decision. Monotonic storage, authenticated floor delivery and
atomic advancement are responsibilities of the eventual release authority.

The committed golden catalog uses a public synthetic test key. The test program
can create signatures with that key inside temporary directories. The fixture
pair names the approved starting anchors, allowing it to be committed without
a self-reference. The delivery pair lock is emitted separately after both
candidate commits exist. Verify the golden catalog with:

    python3 -B scripts/p5_wp1_contract.py catalog \
        --root release/p5-wp1/golden/catalog \
        --trust release/p5-wp1/golden/trust.json \
        --floor release/p5-wp1/golden/floor.json --now 1800000000

Use P5_OPENSSL to select an installed OpenSSL CLI with Ed25519 support. Run the
offline regression suite with:

    python3 -B scripts/p5-wp1-test.py --backend "$TERMINAL_AGENT_REPO" \
        --client "$DEVICE_AGENT_REPO"
