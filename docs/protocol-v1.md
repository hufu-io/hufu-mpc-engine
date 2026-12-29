# HuFu MPC testnet protocol v1 (draft implementation contract)

Status: test-only, disabled in ordinary releases. This is a new 2-of-2 wallet;
existing App and extension single-key wallets are not converted or split.
App participant = 0, Chrome participant = 1. Loss of either share is **not**
recoverable in this phase. Session recovery does not provide device recovery.
No production enablement, automatic approvals or automatic broadcasting.

## Networks and intent

FullOn Testnet: `18b4d5837d83a8f7203ea57cb7ab37b9cef59547ea307e70b1bf1103cb06043f`.
Ethereum Sepolia: `eip155:11155111`. Reject every other chain.

Intent has exactly `version,id,keyset,epoch,chain,account,origin,kind,expires,payload`.
Version=1; id and keyset are 32-byte lowercase hex. Epoch starts at 1. FullOn
account is its on-chain account name, EVM account its aggregate public key's
address. Origin is a canonical HTTPS origin or the internal `hufu://wallet`.
An invitation is not proof of a website origin: external requests must obtain
origin from the trusted bridge/session, never from supplied display text.
Expires is Unix seconds, at most 15 minutes ahead. Integers must be safe JSON
integers; chain quantities use exact hexadecimal/decimal strings, never floats.

Kind `fullon_transaction`: payload `{transaction: <structured transaction>}`.
Kind `evm_transaction`: payload `{transaction: <fully specified transaction>}`.
Kind `evm_personal_sign`: payload `{message: <0x-prefixed hex bytes>}`.
No generic raw-hash API. Unsupported transaction variants are rejected.

Canonical JSON recursively sorts object keys, preserves array order, uses UTF-8
and no whitespace. Fingerprint = SHA256(canonical intent). Each device reconstructs
and verifies the actual signing preimage independently, including ABI and account
permissions; an identical fingerprint by itself is not evidence of valid ABI.

## Pairing

App creates an authenticated test relay pair. Its local record contains its own
transport private JWK, public key, pair capability, peer public key, the verified
fingerprint, keyset, epoch and later aggregate public key/account. A pairing offer
contains `version=1,pair,chain,token,publicKey,expires,pairExpires`; it never contains a wallet
share. Here expires is the fifteen-minute pairing confirmation deadline; pairExpires
is the separate seven-day mailbox lifetime. Chrome returns `version=1,pair,publicKey`. Treat the offer as sensitive.
Both users compare the fingerprint, not just the displayed device names:
SHA256(canonical `{domain:"hufu-mpc-pair-v1",pair,appPublic,chromePublic}`).
Public keys are uncompressed 65-byte P256 SEC1 lowercase hex. Both endpoints
must explicitly confirm the same fingerprint before any DKG/signing operation.
Revocation clears local permission and disables the relay pair. It does not
rotate a chain key or make the remaining participant able to sign alone.

## End-to-end encrypted mailbox

Use WebCrypto P256 ECDH, HKDF-SHA256, AES-256-GCM. HKDF salt is the 32-byte pair ID;
info is UTF-8 `hufu-mpc-e2e-v1:<fingerprint>:<sender party>`. Random 12-byte nonces,
128-bit authentication tags. Never reuse plaintext packets with new contexts.

Packet has exactly `version,pair,session,party,seq,nonce,ciphertext`. Session is a
32-byte lowercase hex ID; seq starts at 1 separately per session and sender.
AAD is canonical JSON of `version,pair,session,party,seq`. nonce/ciphertext are
lowercase hex; ciphertext includes the GCM tag. Max plaintext 1 MiB.
Authenticated plaintext has exactly `type,body`. Types include `invitation`,
`keygen-approved`, `keygen-saved`, `sign-approved`, `protocol`, `result`; `cancel` is reserved and is not sent by the current UI.
The local journal persists the original ciphertext **before first HTTP send**;
lost acknowledgement retries the identical packet. Duplicate ciphertext is
acknowledged; conflicting ciphertext with the same identity is rejected.

Mailbox endpoints under `https://tapp.hufu.io/api/hufu/v1/mpc`:
- POST `/pairs`, JWT required, `{chain}` -> `{pair:{id,chain,expires},token}`.
- POST `/pairs/:id/packets`, encrypted packet -> `{accepted:true}`.
- GET `/pairs/:id/packets?session=<id>&after=<seq>` -> ordered peer packets.
- GET `/pairs/:id/inbox` -> `[{session,expires}]`, metadata only.
- DELETE `/pairs/:id` revokes the capability.
Pair operations use `X-HuFu-MPC-Token`; packet/inbox operations also use
`X-HuFu-MPC-Party`. No capabilities in URLs/logs. Sessions expire after 15 minutes;
server limits bytes, batches and sequence count. Relay never receives shares.

## Protocol and recovery

Published CGGMP24 0.7.0 secp256k1 n-of-n APIs, exactly two participants.
DKG and auxiliary generation return each participant's **local** share only.
Execution ID = SHA256(UTF8 `hufu-mpc-v1:<session>:<stage>`), stage keygen/aux/sign.
Protocol message body: `sender,id,stage,execution,type,body`. The library owns
proofs, randomness and message validation; this adapter implements no curve math.
Only deliver incoming library messages when its machine requests one.

Before signing, both approve `session,fingerprint,hash,preimageCommitment,canonical`.
preimageCommitment is SHA256(UTF8(lowercase preimage hex)); it binds the exact
locally encoded bytes even if two RPCs disagree about an ABI. During keygen the
approval also binds context `{chain,keyset,epoch}`. Both devices independently review and authenticate.
FullOn uses SHA256(original signing preimage); EVM uses
Keccak256(original signing preimage). FullOn compact-signature encoding may need
bounded fresh protocol attempts; these remain inside one claimed reviewed
operation and never expose a noncanonical result or initiate a transaction.
Do not restart such attempts after process loss.

Journal claim -> review/authentication -> protocol-active -> locally verify ->
persist final result -> return. Repeated intent ID returns the saved verified
result; changed content, epoch, chain, account or origin is rejected. A process
that loses its live cryptographic machine never reconstructs/replays it. It may
only recover an already completed peer result and independently verify it.
Unknown broadcast status must be queried by the original transaction ID; never
create a new transaction or charge a fee as part of transport retry.
A rejected review is terminal for that local request. Locking or closing the
test page terminates its worker. Peers may need to observe expiry if the other
device is offline; the cancel message type is reserved for future advisory
delivery. Notifications and relay messages never substitute for local approval.

## Notices and implementation limits

A notice contains only type `mpc_signing`, pair ID and session ID. Treat it as an
untrusted hint, load the local confirmed pair, then decrypt and validate the
invitation. Opening a notice opens review; it never signs. Polling is fallback.
Chrome full-tab lifetime is required for a live WASM worker; popup close, service
worker suspension or App process termination is not a resumable library state.
No claim of cross-device acceptance until actual App and Chrome entrypoints run.


## Implemented test entry boundary

Private App/extension test runtimes currently accept only `origin=hufu://wallet`.
HTTPS origins in the reusable policy/codec are reserved for a future trusted
DApp/session bridge; a peer-supplied origin is never an independently verified
website origin. This phase does not add general DApp MPC signing compatibility.
The common recovered-result JSON is canonical `{version:1,fingerprint,result}`,
where result is `{signature,recovery,publicKey,digest}` from the local library.
Both endpoints independently verify it and derive their chain-specific envelope.
No recovery path starts a fresh MPC machine or submits a transaction.
