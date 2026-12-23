# Native witness engine decision (S1 r2)

Select an independently pinned pure-Go SQLite engine for macOS/Windows/Android source and ABI builds. This replaces the selected target implementation, not the protected wire contract or eight-member join proof. Original C++ remains an independently regressed alternative and is not selected for the older macOS deployment target.

The private module deliberately has its own MVS graph, local replacements and effective dependency notices. WAL + FULL + fullfsync/checkpoint_fullfsync is required. Existing identity/engine/WAL is checked before writes; foreign databases fail closed. Restart consumes no new live authority and returns START_DISABLED. Dev-only provisioning is private, one-use and cannot be supplied over a public transport. Release builds contain no usable issuer.

B1/B2/B4 transactions serialize under the gate. Original G and final receipt bytes are immutable. Formal RESULT_RECORDED requires original native body returns and actual app Wait; observers, cancellation and persisted DATA never synthesize live join. Receipt ACK loss remains UNKNOWN/HOLD. WorkerSHA signed in Profile pins this engine and prevents silent selection of the old C++ store. No in-place migration is offered.

The Windows private-file and atomic Job/pipe source is cross-built, not run. Android packages PIE executables as extracted native libraries; modernc Android vendor/runtime support, SELinux, VFS/fsync and process lifecycle remain S2 validation obligations. This is a source/build decision, not PLATFORM_READY or production approval.
