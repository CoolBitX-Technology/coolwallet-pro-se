---
status: in-progress
owner: Hank Liu
created: 2026-12-17
---

# Plan: Ephemeral keys for App ↔ card encryption (CW-29850, interim hardening)

> 🔵 In progress

## 1. Goal

Every encrypted exchange between the App and the card uses a key pair generated for that one exchange and discarded afterwards, so a recorded command log cannot be decrypted later, whichever long-lived key leaks.

Success criterion: on the simulator, register, setSeed, getPairPwd and readAccountExtendedKey work through the new flow; the legacy formats are rejected; and a test that holds `KEY_SE_TRANS` plus the full APDU log cannot recover the plaintext.

## 2. Context

Today the App encrypts `8010` and `802A` with ECIES against the card's static `KEY_SE_TRANS`, and the replies (`801A`, `8098`) are encrypted to the App's static pairing key. Whoever obtains one of those keys later can decrypt every exchange they recorded.

This is an interim step. It gives forward secrecy only. Card authentication is a later design, built on the backend secure channel from CW-29467.

## 3. Scope

### In scope

- [x] New command `8058` (getEphemeralKey): the card generates a one-time key pair in RAM and returns the public key signed with `KEY_SE_TRANS`.
- [x] `8010` register and `802A` setSeed decrypt with the one-time private key instead of `KEY_SE_TRANS`.
- [x] `8010` with P1=0 (plaintext register) is rejected.
- [x] `801A` getPairPwd and `8098` readAccountExtendedKey encrypt the reply to a one-time public key supplied by the App in a signed request, instead of the App's pairing key.
- [x] `8088` is disabled on Pro (returns `6D00`, as `808A` already does).
- [x] `EcdhUtil.decrypt` validates the ciphertext length and returns `6700` for a malformed payload (port of the lite-se check).
- [x] `host-sim/McuLayer` stops saving and replaying the `8010` body.
- [x] Protocol note for the SDK team, CHANGELOG entry, firmware version bump.
- [x] Two `DeviceManager` fixes for `801A` getPairPwd that are unrelated to the key exchange but ship in the same firmware version (350): `PinCode.update` no longer allocates a new array on every call and writes the PIN and its copy in one transaction; `getPassword` reads from its workspace offset and releases it. Taken from the closed CW-21301 branch (PR #45), where they were never merged.
- [x] `801A` and `802C` check that the app's one-time key is a point on the curve before they change any state (found in the code review).
- [x] Two input checks that the code review found in existing code, tracked as subtasks of CW-29850 and shipped in 350: an extended APDU that does not fit the command buffer returns `6700`, and a seed payload that is not 64 or 160 bytes returns `6700` for `802A` and `8022`.
- [x] Findings of the Go card's code review (lite-se PR #26) that also applied to Pro, fixed the same way and with the same status words: `8010` / `802A` decrypt into the RAM workspace and erase it; the one-time key is erased on any exception, with the derived AES key; `806A` / `806C` check the entry count; `80E0` / `80E2` check their lengths and share counts.

### Out of scope (explicit)

- Card authentication (long-term card key, certificate, backend attestation). Planned after CW-29467.
- Accepting the legacy formats alongside the new ones. Compatibility with old firmware lives in the SDK, which switches by `getVersion`.
- SDK, App, lite-se and coolwallet3-se-test changes. Listed under Testing and Risks where they affect this work, but they are separate PRs in other repos.
- `KEY_SE_ENC` for `8080`/`8082`: the data is stored in the SIO applet and never leaves the card.

### Deferred

- Removing code that only `8088` used (`UniqueImplement.deriveBackupCardKey`, `KeyStore.SEBackupPubKey`, `SEBackupChainCode`). Wait until CW-29467 lands, since it touches the same backup code.
- A user-presence check for backup. Superseded by the CoolSeed flow in CW-29467.

## 4. Approach

### 4.1 `8058` getEphemeralKey (new)

| | Bytes |
|---|---|
| Request data | `challenge` (16, random from the App) |
| Response | `type` (1) ‖ `ephPub` (65, uncompressed) ‖ `signature` (DER, variable) |

- `type = 0x01`: `signature` is ECDSA over `SHA-256("CW-EPH-1" ‖ cardId ‖ challenge ‖ ephPub)` with `KEY_SE_TRANS`. The type byte lets a later version change who vouches for the key without changing the command.
- The App verifies the signature with the card's `KEY_SE_TRANS` public key, which it already derives from the card id.
- The private key is 32 random bytes from the TRNG, reduced into `[1, n-1]`, held in a `CLEAR_ON_DESELECT` transient array in `Main` next to `nonce` and `signAesKey`. No key objects are allocated per call (the card has no garbage collection).
- A new call replaces the previous key. No signature from the App is required: the command reveals nothing and must work before pairing.

### 4.2 `8010` and `802A`

- Both call `EcdhUtil.decrypt` with the one-time private key. The payload format is unchanged: `appEphPub` (65) ‖ `MAC` (20) ‖ ciphertext.
- The one-time key is cleared as soon as a decrypt is attempted, whether it succeeds or fails. Without a valid key the command returns `6950`.
- A legacy payload (encrypted to `KEY_SE_TRANS`) therefore fails: either `6950` when no `8058` came first, or a MAC mismatch.
- `8010` P1=0 returns `6952`. P1=1 stays the encrypted form.
- Order for setSeed: `8058` → `8054` getNonce → `802A`. The key must survive the `8054` in between, so its validity is its own transient flag, not a `CardInfo` per-command flag.

### 4.3 `801A` and `8098`

- `801A`: the request data gains `appEphPub` (65) in front of `appId ‖ signature`. It is covered by the App's signature in `Check.verifyCommand`. The reply is encrypted to `appEphPub`.
- `8098` is not signed itself; `802C` authorises it. `802C` gains `appEphPub` (65) in its signed data, the card keeps it in a transient array, and `8098` encrypts to it.
- A public key that is not a valid curve point returns `6951` rather than surfacing a `CryptoException`.

### 4.4 `8088`

- The case is commented out with a note, like `808A`, and falls through to `6D00`.

### 4.5 Error codes (`ErrorMessage`, 69xx)

`6930`-`6931` and `6940`-`6949` are taken by CW-29467, so this plan uses `6950`-`6952`.

| Code | Meaning |
|---|---|
| `6950` | No one-time key: call `8058` first |
| `6951` | One-time public key from the App is not a valid point |
| `6952` | Plaintext register (`8010` P1=0) is not accepted |

### 4.6 Files

- `src/coolbitx/Main.java`: `8058` case, the four changed cases, `8088` disabled, transient arrays, version.
- `src/coolbitx/EcdhUtil.java`: length validation.
- `src/coolbitx/ErrorMessage.java`: three codes and the header comment.
- `host-sim/McuLayer.java`: drop the register save and replay.
- `docs/ephemeral-key-exchange.md`: the protocol note for SDK and App.
- `CHANGELOG.md`.
- No change in the crypto submodule.

## 5. Alternatives considered

### Alternative A: unsigned ephemeral key
- **What**: `8058` returns only the public key.
- **Why not**: the signature costs one existing signing call, and it keeps the response shape that the later authenticated version needs.

### Alternative B: long-term card key with an HSM certificate
- **What**: the direction written on the ticket: per-card key generated at personalisation, certificate issued by the company HSM.
- **Why not**: shipped cards have no personalisation step and the main applet is deleted on every OTA, so it needs an enrolment flow and a storage decision. Deferred to the design after CW-29467.

### Alternative C: keep legacy and new formats side by side on the card
- **What**: select the format with P1 or a new INS and accept both.
- **Why not**: two code paths in the CAP and in tests. Decided: compatibility lives in the SDK.

## 6. Diagrams

### App → card (setSeed; register is the same without getNonce and the App signature)

```mermaid
sequenceDiagram
    participant App
    participant Card
    App->>Card: 8058 challenge(16)
    Note over Card: d = random, Q = d·G (RAM only)
    Card-->>App: 01 ‖ Q ‖ Sign(KEY_SE_TRANS, "CW-EPH-1"‖cardId‖challenge‖Q)
    Note over App: verify signature with the card's SE_TRANS public key
    App->>Card: 8054 getNonce
    Card-->>App: nonce
    App->>Card: 802A ECIES(Q, seed) ‖ appId ‖ sig
    Note over Card: decrypt with d, then clear d (also on failure)
    Card-->>App: 9000
```

### Card → App (readAccountExtendedKey)

```mermaid
sequenceDiagram
    participant App
    participant Card
    Note over App: a = random, A = a·G
    App->>Card: 8054 getNonce
    Card-->>App: nonce
    App->>Card: 802C A ‖ appId ‖ sig (A is inside the signed data)
    Note over Card: keep A in RAM
    Card-->>App: 9000
    App->>Card: 8098 path
    Card-->>App: ECIES(A, publicKey ‖ chainCode)
    Note over App: decrypt with a, then discard a
```

### Lifetime of the card's one-time key

```mermaid
stateDiagram-v2
    [*] --> None
    None --> Ready: 8058
    Ready --> Ready: 8058 (replaced)
    Ready --> Ready: other commands (e.g. 8054)
    Ready --> None: 8010 / 802A decrypt attempted
    Ready --> None: deselect / power loss
    None --> None: 8010 / 802A → 6950
```

## 7. PR Breakdown

One PR. The change is about 320 lines, over the usual 200-line target, but the pieces are not releasable separately: the SDK switches on a single firmware version, so every intermediate state of `main` would be a firmware that speaks half of the new protocol under an old version number. The commits are kept separate so the review can go command by command.

### PR 1: One-time keys for App ↔ card encryption — ~320 lines
- **Category**: Feature
- **Branch**: `feat/CW-29850-forward-secret-key-exchange` (current; it already carries `refactor: remove code that is never called`, which ships with this PR)
- **Goal**: every encrypted App ↔ card exchange uses a one-time key, and the firmware version tells the SDK so.
- **Depends on**: none
- **Merge order**: 1st
- **Commits**:
  - [x] `fix(ecdh): reject malformed ciphertext lengths in decrypt`
  - [x] `feat(main): add 8058 to issue a signed one-time key`
  - [x] `feat(main): decrypt register and setSeed with the one-time key`
  - [x] `feat(main): reject plaintext register`
  - [x] `feat(main): encrypt replies to the app's one-time key` (getPairPwd and readAccountExtendedKey in one commit: they share the two helpers)
  - [x] `feat(main): disable 8088 on Pro`
  - [x] `chore(host-sim): stop replaying the register command`
  - [x] `docs: describe the one-time key exchange for the SDK`
  - [x] `chore(release): bump firmware version for the one-time key exchange`

## 8. Testing strategy

- **Unit tests**: none in this repo; it has no unit test harness for the applet.
- **Integration**: coolwallet3-se-test against the simulator built from this branch. Its helpers that encrypt `8010`/`802A` and decrypt `801A`/`8098` need the new flow for the new version number; that is a PR in that repo, required before this PR can be called verified. New cases to add there:
  - legacy `8010` P1=1 and `802A` without `8058` → `6950`
  - `8010` P1=0 → `6952`
  - a second `802A` reusing the same one-time key → `6950`
  - `8058` twice, then a payload for the first key → rejected
  - `801A` / `802C` with an invalid point → `6951`
  - `8088` → `6D00`
  - forward secrecy: with `KEY_SE_TRANS` computed in the test and the full log, the recorded `802A` payload cannot be decrypted
- **Manual verification**: build the CAP, install on test card CWP600000, run register, setSeed and one signing flow from the test suite on hardware.
- **CAP size**: measure before and after, as done for the dead-code cleanup.
- **Not tested**: SDK and App behaviour (other repos).

## 9. Risks & open questions

- **Decided (2026-12-17)**: the firmware version is 350. CW-29467 (backup card) was on 350 but is postponed and takes a later number; its branch must be renumbered when it is rebased.
- **Assumption**: the App can produce a 16-byte challenge and verify an ECDSA signature against the SE_TRANS public key it derives today. If the SDK does not hold that key, `type 0x01` cannot be checked and the note must say how the App obtains it.
- **Risk**: malformed input must end in a status word, not in an uncaught exception. Mitigation: validate lengths and curve points before use, and run the malformed-input cases on the simulator before any card install.
- **Risk**: merge conflicts with CW-29467 in `Main.java`, `ErrorMessage.java` and `CHANGELOG.md`. Mitigation: disjoint INS (`58`) and error ranges (`6950`-`6952`); whichever merges second rebases.
- **Risk**: the SDK picks the flow by the version the card reports. The handling is in the SDK and is described in the protocol note.
- **Out of scope**: exchanges recorded before the upgrade. The ticket's transition tasks cover them.
- **Resolved (2026-12-23)**: the two transient arrays add 98 bytes of `CLEAR_ON_DESELECT` RAM. The 350 CAP installs on the test card, and the first SELECT takes 1.36 s on the contactless reader, the same as 349.
- **Known limits**: the limits found in the code reviews are left for the card authentication design. They are not listed in this repository; ask Hank.
- **Not verified**: `8022` is sent by the MCU, and the length check for it (64 or 160 bytes) was only tested by sending `8022` to the simulator. Hank confirmed that the MCU sends 160 bytes. Create a wallet on a real device before release.
- **Resolved**: `AUTH_GET_KEY` is never cleared once set, so `8098` can be read any number of times until the applet is deselected. The App's one-time key from `802C` has the same lifetime and is replaced by the next `802C`.

## 10. Done criteria

- [ ] PR 1 merged
- [x] coolwallet3-se-test passes against the simulator with the new flow, including the new negative cases
- [x] Legacy `8010`, `802A` and `8088` are rejected with the codes above
- [ ] The forward-secrecy test fails to decrypt a recorded `802A` with `KEY_SE_TRANS`
- [x] Register, setSeed and signing verified on a physical card (2026-12-23, IC serial 16760999, card id CWP600000): the 350 CAP installs, and `OneTimeKeyTest`, `DeviceTest`, `RegisterTest`, `CardInfoTest`, `BackupTest`, `EcdhLenTest`, `ShamirTests` and `BSCSignMessageTest` pass, with the invalid app key, oversized extended APDU, register and seed length (`8010`, `802A`, `8022`), index id count and Shamir length cases. The full suite was not run on the card.
- [ ] `docs/ephemeral-key-exchange.md` reviewed by the SDK owner
- [ ] CHANGELOG entry and version bump merged
- [ ] CAP size delta recorded in the PR description

---

## Appendix: decisions log

- 2026-12-17 — Compatibility with old firmware lives in the SDK; new firmware rejects legacy formats — one code path on the card.
- 2026-12-17 — No long-term card key or certificate in this work; the one-time public key is signed with `KEY_SE_TRANS` — works on shipped cards, and authentication is redesigned after CW-29467.
- 2026-12-17 — The MCU does not filter INS values and does not replay `8010`; plaintext `8010` P1=0 is rejected.
- 2026-12-17 — Scope is `8010`, `802A`, `801A`, `8098`, plus disabling `8088`.
- 2026-12-17 — One PR instead of three — the parts cannot be released separately because the SDK switches on one firmware version.
- 2026-12-18 — Firmware version is 350 (CW-29467 is postponed and takes a later number). The two `801A` pairing password fixes from CW-21301 are included in this PR instead of a separate one, so that 350 is one version bump and one CHANGELOG section in the history.
- 2026-12-23 — The code review found no blocking issue. Fixed before the PR: `801A` / `802C` validate the app's one-time key first; a card-side encryption error is no longer reported as `6951`. The remaining findings are known limits; they are not listed in this repository.
- 2026-12-23 — Two input checks (extended APDU length, seed length) came out of the same review. Hank decided to fix both in this PR and made them subtasks of CW-29850. `8022` gets the same seed length check as `802A`: the MCU sends 64 + 96 bytes.
- 2026-12-23 — `Secp256k1.signRFC6979` released less workspace than it allocated; fixed in the crypto repo (PR #19), and the submodule moves to that merge commit.
- 2026-12-23 — The Go card's review found five issues that Pro shares. Hank decided to fix all of them in this PR, with the Go card's status words (`6A86` for a count out of range, `6700` for a length). Both cards keep accepting an empty secret in `80E0`: the existing test suite sends one, and it cannot run past a buffer.
