# HuFu local threshold engine (test-only)

Thin integration of published `cggmp24 = 0.7.0`, secp256k1 generic m-of-N (adapter v2, 2 <= m <= N <= 16).
Legacy 2-of-2 remains supported. No dealer,
complete-private-key reconstruction, private-key import or raw-digest signing API.
Uses original transaction/message preimages with the library's SHA256/Keccak APIs.

The current App and Chrome test assets were compiled **remotely in an isolated a3 container**, using
Rust 1.88 / wasm-bindgen 0.2.100. `Cargo.lock` records dependency resolution. This
is not an App or extension package build or a production-approved crypto engine.
Review and external security acceptance remain necessary before production use.

`web/` is the private worker and transport source. Copies in App `assets/mpc/`
and extension `public/mpc/` must be byte-identical; each manifest records SHA256.
No engine asset is exposed as an extension web-accessible resource or DApp API.
The App pins the local manifest before starting its isolated WebView worker.

Reproduce the isolated **runtime** test, without compiling:

    HUFU_MPC_ASSETS=/absolute/path/to/hufu_app/assets/mpc node tests/run.mjs

It uses two separate workers, never returns shares to the parent, and verifies
that both participants produce the same aggregate public key and final signatures.
Only throwaway keys are generated. The workers discard their local shares at exit.
The test can take 10 minutes; the measured first run used ~8 minutes for auxiliary
setup and 17-22 seconds per signature on the development machine. These are not
mobile benchmarks. Do not reduce cryptographic security parameters for speed.

This test is **not** a real App/Chrome interaction, a mined testnet transaction,
a device-keystore test, a lost-device recovery test or a production audit.

Generic group runtime tests (existing remotely compiled artifacts only):

    node tests/threshold_run.mjs 3 2 /absolute/path/to/hufu_app/assets/mpc
    node tests/threshold_run.mjs 5 3 /absolute/path/to/hufu_app/assets/mpc
    HUFU_MPC_ASSETS=/absolute/path/to/hufu_app/assets/mpc node tests/worker_api.mjs

All N isolated workers participate in setup, then exactly m sign. The parent sees
only encrypted, recipient-specific packets, public key metadata and signatures.
See `docs/group-protocol-v2.md` for selection, local-only share storage,
idempotency and the actual acceptance boundaries. Larger N support is a capability
ceiling, not a claim that every policy has been tested on a mobile device.
