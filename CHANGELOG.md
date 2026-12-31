## [351] - 2026-12-31

- `CoolSeedBackup` back the wallet up to a CoolSeed backup card and restore it from one (CW-29467). The interface follows se-cool-seed `docs/backup-card-spec.md`. The data is a TLV list with `BackupController`'s type numbers (`01` seed, `05` Cardano seed) cut into segments, each encrypted with `EcdhUtil` for the other card. The card number in `84B0` is format-checked and not stored.
  - `84B0` (backend, C-MAC): CoolSeed public key (65) ‖ card number length (1, 1-16) ‖ card number (ASCII). A malformed key or length returns `6941`. It is the key to export to, and during a restore (after `84B4`) the key every segment must come from. A new key drops the export or import in progress.
  - `80B1` (signed): start an export with the 8-digit BCD password (4 bytes) and a new random backup ID. Needs a wallet.
  - `80B2` P1 = segment number: the segment encrypted for CoolSeed. A segment can be requested again.
  - `80B3`: compare the hash CoolSeed returned with SHA-256(backup ID ‖ data). A match ends the export; a mismatch returns `6945` and keeps it.
  - `84B4` (backend, C-MAC and R-MAC): a new one-time restore public key (65), with an R-MAC. Only without a wallet. It drops the CoolSeed key, so the backend sends `84B0` again after it.
  - `80B5`: one restore segment encrypted for the restore key. The first 65 bytes must equal the `84B0` key: otherwise `6949`, or `6940` when there is no `84B0` key. The wallet is written after the last segment; a segment sent again before that is ignored, a first segment of another backup starts over, and unknown TLV types are skipped.
  - `8056` reset also clears the CoolSeed export and restore state.
  - The backup is built and decrypted in the RAM workspace, which is erased when the command ends. The segments of an import in progress are kept until it ends or is dropped, and erased then.
  - An import that was cut off while the wallet was written finishes when any of its segments is sent again. Once the wallet is written, a segment sent again returns `6881`.
  - `8022`, `8024`, `802A` and `8082` drop the export and the import in progress.
  - The state is allocated on the first `84B0` or `84B4`, not at install: creating the applet already takes about 1.2 s, and contactless readers drop an INSTALL that runs past 1.3-1.5 s.
- `SecureSession` relay the GP secure channel handshake of the Security Domain (SCP02) to the backend: `8050` with an 8-byte host challenge is INITIALIZE UPDATE (`hi` carries a 20-byte appId), `8482` is EXTERNAL AUTHENTICATE. CLA `84` commands are accepted only in a session with C-MAC, and the session is reset on deselect.
  - A CLA `84` command that is answered with an error after its C-MAC was verified ends the session, so the backend opens a new one. Without this the R-MAC of the next response did not verify, in a new session too.
- `Main` `8070` (delay) returns no data: P2 is ignored.
- `ErrorMessage` add `6930`-`6931` (secure channel without C-MAC / R-MAC) and `6940`-`6949` (CoolSeed backup errors).
- Build: compile against the GlobalPlatform API 2.3.0 (`gp230.jar`, `globalplatform.exp`), which `scripts/setup-libs.sh` now extracts. The simulator uses a stub secure channel that never authenticates.

## [350] - 2026-12-29

- **BREAKING:** every encrypted exchange between the app and the card uses a key that exists for that exchange only, so a recorded exchange cannot be decrypted later with `KEY_SE_TRANS` or the app's pairing key. The SDK must pick the flow by card version (`getVersion` <= 349: old flow, >= 350: new flow). See `docs/ephemeral-key-exchange.md`. (CW-29850)
  - `Main` add `8058` (getEphemeralKey): takes a 16-byte challenge and returns `type(1) || one-time public key(65) || DER signature`. `KEY_SE_TRANS` signs `SHA-256("CW-EPH-1" || cardId || challenge || public key)`. The key decrypts one `8010` or `802A`: it is erased as soon as a decryption is attempted, whether that succeeds or not. A command rejected before decryption leaves the key in place.
  - `Main` `8010` (register) and `802A` (setSeed) decrypt with the key from `8058` instead of `KEY_SE_TRANS`.
  - `Main` `8010` with P1 other than 1 (plaintext register) is rejected with `6952`.
  - `Main` `801A` (getPairPwd) and `802C` (authGetAccountExtendedKey) take a one-time public key of the app as their signed payload. The replies of `801A` and `8098` (readAccountExtendedKey) are encrypted to it instead of the app's pairing key. Both commands check that the key is a point on the curve before they change anything, and return `6951` if it is not.
  - `Main` disable `8088` (backup to a backup card). It now returns `6D00`; the CoolSeed backup replaces it.
  - `ErrorMessage` add `6950` (no one-time key is ready), `6951` (the app's one-time public key is invalid), `6952` (plaintext register rejected).
- `DeviceManager` `801A` (getPairPwd) no longer uses up EEPROM on every call: `PinCode.update` allocated a new array for its copy of the password each time, and the card has no garbage collection. The array is now reused when the length is unchanged.
- `DeviceManager` `PinCode.update` writes the PIN and its copy (read by the backup) in one transaction, so a power loss between the two cannot leave the backup with a stale password.
- `DeviceManager.getPassword` reads the new password back from the workspace offset it was written to, instead of offset 0, and releases the workspace afterwards. No change in behaviour: the offset was always 0.
- `EcdhUtil.decrypt` rejects a ciphertext that is shorter than one block, longer than 640 bytes or not a multiple of 16 bytes with `6700`, before any key agreement.
- `Main` rejects an extended APDU whose data does not fit the 3800-byte command buffer (more than 3793 bytes) with `6700`.
- `KeyManager.setSeed` rejects a seed payload that is neither 64 bytes (seed) nor 160 bytes (seed and Cardano master key) with `6700`, for both `802A` (setSeed, after decryption) and `8022` (setSeed from the MCU, which sends 160 bytes).
- `Main` `8010` (register) and `802A` (setSeed) decrypt into the RAM workspace and erase it when the command ends. The ciphertext length is checked before the one-time key is used: `8010` must be 197 bytes, and the encrypted part of `802A` 165 or 261 bytes; anything else returns `6700` and leaves the key in place.
- `Main` the one-time key is erased whatever the decryption throws, and the AES key object that held the derived decryption key is overwritten too.
- `Main` `806C` (getIndexIdData) and `806A` (updateIndexIdData) reject a count of more than 80 entries (P1) with `6A86`, and `806A` rejects data shorter than the count with `6700`.
- `Main` `80E0` / `80E2` (Shamir) check the secret length, the share counts and the workspace they need, and return `6700` or `6A86`.
- `host-sim` no longer saves and replays the register command at startup: pair again after starting the simulator.
- Remove code that was never called: `RlpDecoder`, `MathUtil.and` / `rotl`, `WorkCenter.checkAPDUEmpty`, `NonceUtil.INDEX_MAX` / `INDEX_MIN`, `ErrorMessage.WORKSPACE_APDU_NOT_EMPTY` (`6F42`), the SHA-512/224 branch of `Sha2`, and the unused rows of `Blake2b.SIGMA`. The CAP load file is about 0.9 KB smaller before the changes above.

## [349] - 2026-11-27

- No functional change: the same code as 348 with a new version number, for checking that a CAP signed with the new token key installs after the key rotation (CW-29942).

## [348] - 2026-10-29

- `ScriptInterpreter` add script version 13 command `0xC9` (UTXO section): the script stops there, and `80AA` then runs the rest of the script once per UTXO with the UTXO data as its argument. The section appends what is to be signed to the transaction buffer, which is hashed with the header's hash type (0: signed as is, must be 32 bytes). This lets a script express sighashes that nest the UTXO data in several hashes, such as ZEC v5 (ZIP-244), without coin-specific code in the SE.
  - Every UTXO starts from where the main part of the script left the buffers: caches, argument, array counters and script digests cleared, transaction buffer cut back, confirmed content restored. This also holds after a UTXO fails. A UTXO section must read only what the main part left and what the current UTXO writes.
  - A UTXO section cannot change what the user confirms, or the transaction data and coin type the main part left; `80AA` cannot supply a hash key for it.
  - Only `80AA` signs a script with a UTXO section: `validateSignState` rejects it for every other signing command, and `80A4`, which does not use it, rejects it too.
- `ScriptInterpreter` `80AC` invalidates the previous execution, even when the new script's signature is invalid, so signing returns `6A90` until `80A2` runs the new script.
- `ErrorMessage` add `6A96`-`6A9C` for UTXO section errors: nested section, hash key supplied, UTXO data split across APDUs, confirmed content modified, a result that is not 32 bytes with hash type 0, main part modified, and signed by an APDU other than `80AA`.
- `Main` disable `808A` (recover data from a main card): it is a backup card command, and a Pro card holds no backup key for it. It now returns `6D00` (`SW_INS_NOT_SUPPORTED`); the SDK already rejects it for Pro.

## [347] - 2026-10-16

- `ErrorMessage` **BREAKING:** renumber custom status words into module-based ranges (SW1 = module, SW2 high nibble = file/feature). Most custom codes changed; SDK/App error mapping must be updated.
  - `69xx` command auth / device / backup, `6Axx` ScriptInterpreter, `6Bxx` NumberUtil, `6Dxx` key derivation / crypto, `6Exx` parsers, `6Fxx` internal state.
  - Codes reused for different errors were split (`6A00`, `6A76`, `6205`, `6D63`); codes in `60xx` / `61xx` / `62xx` were moved out of ISO-reserved ranges.
  - Some old values now carry a different meaning (e.g. `6A01` was "unknown command", now "script signature invalid"; `6A05` was "bit array length invalid", now "script abort"; also `6A02`-`6A04`, `6A10`-`6A12`, `6B04`; 9 values in total). The SDK must pick the error table by card version (`getVersion` <= 346: old table, >= 347: new table) and cannot decode by status word alone.
- `Check` remove the unused helpers `takeString`, `checkArray`, `checkZero` and the two-argument `checkValue` overloads. Their status words (old `6201`-`6204`) could never be returned.
- `Check.checkRange` throws the status word its caller passes in. Its only caller, the script wrap page command (`0xD2`), now returns `6A16` `SCRIPT_WRAP_PAGE_OUT_OF_RANGE` (old `6205`). `6F20`-`6F24` stay reserved.
- `ErrorMessage` split the `6F1x` runtime state group by file, so the high nibble of SW2 identifies the file: `6F10` FlowCounter (unchanged), `6F30` CardInfo (old `6F11`), `6F40`-`6F42` WorkCenter (old `6F12`, `6F13`, `6EA5`), `6F50` Main (old `6091`). `6F11`-`6F15` stay reserved.
- `ScriptInterpreter` reset segment digests at the start of every script execution, so an aborted segmented transaction cannot corrupt the next transaction's hash.
- `Main` reset the shared SHA-256 digest at the start of every command. A command that left it before `doFinal` (an unsupported UTXO script type in `80A4`, or the developMode wildcard signature) made the next command's hash wrong, e.g. a valid signature returned `6904`.

## [346] - 2026-09-07

- `ScriptInterpreter` `ifSigned` (`0x11`) handle RLP and CONCATENATED argType separately. RLP uses `RlpDataParser.decodeChildByIndex` to take `[tokenInfo, sign]` and verifies the signature against `CBPubKey`. An unknown argType returns `6A77` (renumbered to `6A15` in 347). (CW-28307)
- `ScriptInterpreter` advanced hash (`0x5C`) use `RlpDataParser.decodeChildByIndex` to take `[data, context]`.
- `ScriptInterpreter` bump scriptVersion `11` -> `12`.
- `RlpDataParser` add `decodeChildByIndex`, which indexes into list content whose header was already stripped.
- `DeviceManager` cast device array indices to `short`.
- `crypto` submodule `41baaa0` -> `e655b48`; `Installation.java` uses real symlinks. No behavior change.

## [345] - 2026-03-19

- `ScriptInterpreter` bump scriptVersion `9` -> `11`.
- `ScriptInterpreter` the 5th script header byte (formerly argType) is now reserved and ignored. RLP argument mode is selected per command with data source nibble `0xB`: the argument is parsed as RLP, and `[pathLength][path]` follows in the script. Data sources `0xA`, `0xE`, `0xF` and `0x7` use concatenated mode.
- `ScriptInterpreter` add command `0x5C` advanced hash: the data is an RLP list `[data, context]`, where context is a key or a personalization; the hash type comes from the arg nibbles.
- `ScriptInterpreter` add command `0x5D`: set the advanced hash context (key or personalization) for the streaming hash. It must be followed by `0x5A`.
- `ScriptInterpreter` add hash types `0x15` Blake2b-256 and `0x16` Blake2b-512 with personalization (advanced hash), alongside `0x13`/`0x14` (keyed).
- `ScriptInterpreter` plain hash (`0x5A`) and segment update hashing accept `0x13`-`0x16` again, as unkeyed Blake2b-256/512.
- `ScriptInterpreter` give the hash errors separate status words: update hash `6A10`, advanced update hash `6A11`, hash `6A12` (all were `6A0A`). An unknown advanced hash type still returns `6A0A`.
- `ScriptInterpreter` placeholder command `0xC4` accept data length `0` as well as `4`. An invalid length now returns `6701` (was `6700`).
- `RlpDataParser` add `RlpDataParser`, which moves the RLP path traversal out of `ScriptInterpreter`, plus `decodeByIndex`.
- `RlpDataParser` a short list (`0xC0`-`0xF7`) resolves to its payload without the header byte, as long lists already did.
- `RlpDataParser` a string or list longer than 32767 bytes returns `6EB6`. An invalid final prefix now returns the new `6EB7` (was `6EB6`).
- `ShaUtil` add `Blake2b512WithPersonal`.
- `Blake2b` a personalization longer than 16 bytes returns `6D02` (was `6D01`).
- `Ed25519` build the EC private key with size 256 instead of 255.

## [344] - 2026-01-17

- `ScriptInterpreter` fix RLP argument parsing: the arg byte is now consumed before `getInt`, so inline lengths (`0xC`/`0xD` nibbles) and the RLP path are read from the right position.
- `ScriptInterpreter` separate hash and advanced hash. Keyed Blake2b (`0x13`/`0x14`) now goes only through advanced hash (`0x5B`) and the keyed first update of segment signing (key length > 0). Plain hash `0x5A`, transaction hashing and segment data updates return `6A0A` for `0x13`/`0x14`.
- `ShaUtil` use one shared `Blake2b` instance configured with `setDigestLength`/`setKey`, replacing the separate 256/512 instances. Rename the keyed helpers to `Blake2b256WithKey`/`Blake2b512WithKey` and add `Blake2b256WithPersonal`.
- `Blake2b` add `setDigestLength`, `setKey` and `setPersonal` (personalization up to 16 bytes, `6D01` if longer).
- `KeyStore` `setKey` add the missing `break`s in its switch. No behavior change (no callers).

## [343] - 2025-09-30

- `Main` add `0x88` backup to backup card: verify the command signature, derive the backup card public key from `SEBackupPubKey`/`SEBackupChainCode` at index `sha256(cardId) & 0x7FFFFFFF`, then return the backup data ECIES-encrypted to that key.
- `Main` add `0x8A` recover from main card: decrypt with the SE backup private key and restore the data. It returns `6985` if the card is already paired.
- `UniqueImplement` add `deriveBackupCardKey`.
- `ScriptInterpreter` replace RLP argument handling. The argument is no longer pre-decoded into a separate buffer: data source `0xB` and the `0xA` length nibble meaning "RLP item" are removed. When argType is `0x01` and the data source is the argument, each command carries `[pathLength][path]` and data offset/length resolve to the RLP element at that path.
- `ErrorMessage` add RLP parse errors `6EB0`-`6EB6`.

## [342] - 2024-09-30

The keyed Blake2b work listed under 340 and 341 was developed on another line and first reached this line here, so some of it repeats below.

- `ScriptInterpreter` bump scriptVersion `8` -> `9`.
- `ScriptInterpreter` add command `0x5B` hash with key: data is `hashType(1) + hashLen(2) + hashData + keyLen(2) + key`.
- `ScriptInterpreter` add hash types `0x13` Blake2b-256 and `0x14` Blake2b-512 with key.
- `Main` `txPrepSegmentData` (`0xA8`) and `txPrepUTXOSegmentData` (`0xAA`) take the key length in P2 and the key appended after the sign data. The key is applied when the transaction hash is first updated (P1 = `0`).
- `Blake2b` support keyed hashing (key up to 64 bytes, `6D01` if longer), and fix `doFinal` with key missing the update.
- `Blake2b` store the hash state in a persistent array instead of transient RAM, and compress in workspace.
- `KeyStore` stop deriving the SE backup private key; the derivation key constant was removed from `KeyGenerate`. Deriving `KEY_SE_BACKUP` now returns `6EA1`.
- `KeyStore` move SE enc key derivation into `KeyGenerate` with the same algorithm, and add `setKey`. No behavior change.
- `ErrorMessage` add `6EA1` (invalid keyType for key derivation).

## [341] - 2024-08-30

- `Blake2b` fix blake2b with key bug.

## [340] - 2024-08-23

- `Main` update utxo transaction to support blake2b with key hash.
- `ScriptInterpreter` add blake2b with key hash.
- `ShaUtil` add blake2b with key hash.

## [339] - 2024-08-09

- `Main` remove workspace to increase ram space.
- `CardInfo` constructor updated to differentiate between Go Card and Pro Card.
- `Device` constructor updated to differentiate between Go Card and Pro Card.
- `KeyStore` add trans key derivation
- `ErrorMessage` - add ErrorMessage to collect error codes.
- `UniqueImplement` - added UniqueImplement to differentiate method between Go Card and Pro Card.

## [337] - 2024-06-03

- `ScriptInterpreter` add bit to byte array method.

## [336] - 2024-02-20

- `Main` add 80E0 Shamir separate and 80E2 Shamir derive.
- `ScriptInterpreter` fix setBufferInt and getDerivedPublicKey bug.
- `Shamir` support Shamir separate and derive.

## [334] - 2023-12-15

- `Bip86` add tweak key.
- `ScriptInterpreter` add tagged hash.
- `ShaUtil` add bech32m checksum.
- `Schnorr` support Schnorr signature.

## [333] - 2023-08-11

- `ScriptInterpreter` add place holder parameter for utxo.
- `Main` add 80AA for new utxo sign flow.

## [332] - 2023-08-10

- `Blake3` support Blake3.

## [331] - 2023-08-01

- `ScriptInterpreter` fix btc replace-by-fee bug.

## [330] - 2023-06-28

- `ScriptInterpreter` support btc replace-by-fee.

## [329] - 2023-04-27

- `Secp256k1` support deterministic ECDSA.

## [325] - 2022-05-11

- `NumberUtil` support message pack encode.
- `ScriptInterpreter` add message pack command and update arrayEnd to support array and map for message pack.

## [324] - 2022-04-28

- `ScriptInterpreter` support protocol buffer data placeholder.
- `ScriptInterpreter` support showing amount with larger decimal.

## [323] - 2022-03-30

- `ScriptInterpreter` support signing solana spl token.
- `BackupController` support backup without cardano seed.

## [322] - 2022-03-23

- `ScriptInterpreter` support prototype int with 0.
- `Main` support 80A2 consecutive signing.

## [321] - 2022-03-02

### Added

- `ScriptInterpreter` support signing transaction without hash.
- `CardInfo` now contains some information about cardano seed.
- `Main` 8052 with `P1=0x12, P2=0x34` will get device mode(develop/factory or production).

## [320] - 2022-01-13

### Added

- `ScriptInterpreter` support signing data segmentally.
- `Main` new command 80A8 can signing data segmentally.