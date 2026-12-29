# HuFu MPC group protocol v2 — test implementation

Status: uncommitted source implementation, disabled by default. This is not an
App/Chrome device acceptance or a production-ready wallet. No production service
or testnet transaction has been deployed by this work.

## Policy and keyset

The user chooses integers m and N with `2 <= m <= N`. There are no preset-only
combinations. The current adapter capacity is N <= 16; the test backend may impose
a lower maximum. `/mpc/capabilities` and the local engine must both declare version
2, genericThreshold and a sufficient capacity. Exceeding either capacity fails
before enrollment. A 1-of-N policy is not offered as an MPC security policy.

All N devices participate in DKG and auxiliary setup. Signing uses exactly m
selected devices. Device indices are stable roster indices, independent of App or
Chrome platform. Each installation retains one role for a group. DKG never accepts
a centrally generated complete key or exports a complete private key.

Immutable config:

```
{version:2,id:groupId,chain:fullChainId,epoch:1,
 policy:{version:2,threshold:m,participants:N},
 members:[{index:0,publicKey:uncompressedP256Hex}, ...]}
```

The group fingerprint is SHA256 of recursively key-sorted JSON
`{domain:"hufu-mpc-group-v2",config}`. Every device must independently compare
this fingerprint and complete roster with the other devices and authenticate its
confirmation. An invitation/QR is a slot-specific enrollment capability, not a
signature approval. A device saves its generated transport identity and relay
capability before its first network enrollment request. Retries reuse them.
Changing the policy or roster requires a new group, not an edit of an existing
keyset. Device replacement, share refresh and recovery ceremonies are not yet
implemented; existing ordinary wallet backup must not be described as MPC recovery.

## Private transport and requests

Each pair of devices uses the existing P256 ECDH / HKDF / AES-GCM transport.
The private edge identifier is SHA256 of
`hufu-mpc-edge-v2:<fingerprint>:<minIndex>:<maxIndex>`. Lower and upper indices
are edge roles 0 and 1. This role has no relationship to the device platform.

Group frame:

```
{version:2,group,session,sender,recipient,seq,packet:existingAEADPacket}
```

Native P2P messages are encrypted and sent only to the indicated device;
broadcast messages are separately encrypted for each recipient. Sequence numbers
are per directed edge and session. Durable outboxes retry the exact original
ciphertext and nonce. Both client and server reject conflicting frame identities.
The backend stores only public configuration, capability hashes, encrypted push
registration references and encrypted message frames, not signing shares.

A signing task binds the existing v1 structured intent (complete chain ID,
account, origin, request ID, expiry and actual transaction/message payload) to
its group fingerprint and selected participants. Signing is restricted to
FullOn Testnet and Ethereum Sepolia and the private `hufu://wallet` test entry.
There is no unverified external-origin bridge or raw-digest signing API.

The backend freezes the first m approvals including the initiator in a row-locked
transaction, sorted by roster index. All N approvals are required for key setup.
Each participant independently prepares and reviews the original bytes and
reauthenticates; a notification or server status is not an approval. Signing
protocol index is the position in the frozen subset, while the share index is
the original DKG roster index. The adapter checks that mapping.

## Recovery and notifications

Before the first native protocol operation, the device persists `protocol_active`.
After process death this state cannot automatically invoke native signing again.
A saved final result is verified and persisted before delivery. A delivery retry
uses sendOnce and the original ciphertext. Recovery reads an already produced
peer result, checking sender, immutable group, frozen subset, intent fingerprint,
aggregate public key and chain signature. It never starts a signing engine or
broadcasts a transaction. Missing or ambiguous results remain pending.

Foreground polling and optional provider pushes notify the other devices of new
metadata-only tasks. Tapping opens the test review UI; it does not approve,
authenticate or sign. A disconnected device catches up through the inbox.
Provider delivery and real operating-system background behavior remain untested.

## Acceptance boundaries

- Real isolated WASM workers have passed 2-of-3 DKG/auxiliary setup and signing
  with all subsets `[0,1]`, `[0,2]`, `[1,2]`, both SHA256 and Keccak256.
- The source suite covers arbitrary policies, subset ordering, durable exact
  ciphertext retry, role overwrite refusal, authenticated routing, context
  changes, interrupted signing and verified result recovery.
- Backend memory-store/race tests exercise enrollment, concurrent approval
  selection, per-recipient packet isolation and duplicate notification calls.
  They are not a real database/provider acceptance.
- Real isolated WASM 3-of-5 passed setup and subsets `[0,1,2]`, `[0,3,4]`,
  `[2,3,4]` with both hash modes. Auxiliary setup took 17m49s on this development
  host; individual signatures took about 20-23s. This is not a mobile benchmark.
  See `evidence/threshold-3of5.txt`; the test did not cover all ten 3-of-5 subsets.
- No App or extension package build, install, live relay round trip or actual
  FullOn/Sepolia signing/broadcast acceptance has occurred. Flags remain off.
