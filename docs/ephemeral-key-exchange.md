# One-time key exchange (firmware 351 and later)

This note is for SDK developers. It describes how the encrypted commands between the app and a CoolWallet Pro card change in firmware 351, and what the SDK must do to support both old and new cards.

## Why

Up to firmware 349, everything the app encrypts for the card (pairing data, the seed) is encrypted to one fixed card key, `KEY_SE_TRANS`, and everything the card encrypts for the app is encrypted to the app's pairing key. Anyone who later obtains one of those keys can decrypt every exchange they recorded.

From 351, each exchange is encrypted to a key that exists for that exchange only. A recorded exchange cannot be decrypted afterwards, whichever long-lived key leaks.

`KEY_SE_TRANS` is still used, but only to sign the card's one-time key. This is an interim measure: it does not prove that the card is genuine to someone who already holds `KEY_SE_TRANS`. Card authentication with a different key will follow in a later version.

## Summary of changes

| Command | Up to 349 | From 351 |
| --- | --- | --- |
| `8058` getEphemeralKey | does not exist (`6D00`) | new: returns a signed one-time public key |
| `8010` register | P1=0 plaintext, or P1=1 encrypted to `KEY_SE_TRANS` | P1=1 only, encrypted to the key from `8058` |
| `802A` setSeed | seed encrypted to `KEY_SE_TRANS` | seed encrypted to the key from `8058` |
| `801A` getPairPwd | reply encrypted to the app's pairing key | request carries an app one-time key; reply encrypted to it |
| `802C` authGetAccountExtendedKey | no payload | payload is an app one-time key |
| `8098` readAccountExtendedKey | reply encrypted to the app's pairing key | reply encrypted to the key given in `802C` |
| `8088` backup to a backup card | supported | removed (`6D00`) |

The ECIES format itself is unchanged: `sender public key (65) || MAC (20) || AES-CBC ciphertext`. Only the recipient key differs.

## `8058` getEphemeralKey

Request: `80 58 00 00`, data = `challenge (16 bytes)`. The challenge must be fresh random bytes for every call.

Response:

| Field | Length | Notes |
| --- | --- | --- |
| type | 1 | `01`. Identifies the signing key and the signed content. Reject any other value. |
| one-time public key | 65 | uncompressed secp256k1 point |
| signature | variable | DER ECDSA signature by `KEY_SE_TRANS` |

The signature is over:

```
SHA-256( "CW-EPH-1" || cardId || challenge || one-time public key )
```

`"CW-EPH-1"` is 8 ASCII bytes. `cardId` is the raw card id, the same bytes the SDK already uses to derive the `KEY_SE_TRANS` public key.

The SDK must verify the signature with the card's `KEY_SE_TRANS` public key before using the one-time key, and must check that the challenge is the one it just sent. If verification fails, stop: do not send the pairing data or the seed.

Rules for the one-time key:

- It decrypts exactly one `8010` or `802A`, then it is erased, whether that command succeeds or fails. Call `8058` again before every retry.
- A new `8058` replaces the previous key.
- It is lost when the card is powered off or the applet is deselected.

## `8010` register

`80 10 01 00`, data = ECIES payload encrypted to the one-time public key. The plaintext is unchanged (99 bytes).

Sequence: `8058` → verify signature → `8010`.

P1 other than 1 returns `6952`. The plaintext form of register no longer exists.

## `802A` setSeed

Data = `ECIES payload || appId (20) || signature (72)`. Only the recipient of the ECIES payload changes: it is the one-time public key instead of `KEY_SE_TRANS`.

Sequence: `8058` → verify signature → `8054` getNonce → `802A`. The order of `8058` and `8054` does not matter, as long as both precede `802A`.

## `801A` getPairPwd

Data = `app one-time public key (65) || appId (20) || signature (72)`.

The app generates a new secp256k1 key pair for this request and puts the public key (uncompressed, starting with `04`) in the signed data. The card encrypts the pairing password to that key. Decrypt the reply with the one-time private key, then discard it.

## `802C` authGetAccountExtendedKey and `8098` readAccountExtendedKey

`802C` data = `app one-time public key (65) || appId (20) || signature (72)`.

The card keeps the key and encrypts every following `8098` reply to it, until the next `802C` or until the applet is deselected. The app keeps the matching private key for the same period and discards it afterwards. Use a new key pair for every `802C`.

`8098` itself is unchanged apart from the recipient key of its reply.

## `8088` removed

`8088` returns `6D00`. It released the backup on the app's signature alone. The CoolSeed backup replaces it.

## Status words

| SW | Meaning | What the SDK should do |
| --- | --- | --- |
| `6950` | No one-time key is ready | Call `8058`, then repeat the command. Also returned when a payload built for firmware 349 or earlier is sent. |
| `6951` | The app's one-time public key is not a valid uncompressed point | Bug in the SDK: regenerate the key pair. |
| `6952` | Register was sent with P1 other than 1 | Use the encrypted form. |
| `6984` | The payload was not encrypted to the current one-time key (MAC mismatch). Unchanged from earlier firmware. | The one-time key is spent: call `8058` again. |
| `6700` | Wrong length: challenge is not 16 bytes, app key is not 65 bytes, or the ciphertext length is invalid | |
| `6D00` | Command does not exist | `8058` on firmware 349 or earlier; `8088` on 351 or later. |


## Supporting old and new cards

New firmware rejects the old formats, and old firmware does not know the new ones, so the SDK chooses by card version:

- `getVersion` (`8052`) ≥ 351: use the flow in this note.
- `getVersion` ≤ 349: use the existing flow.

### Downgrade risk

The version comes back unauthenticated. Someone who controls the link between the app and the card can report an old version, so that the app falls back to the old flow and encrypts to `KEY_SE_TRANS`. The card cannot prevent this: only the app can refuse.

Recommended handling in the SDK or app:

- Remember, per card id, the highest version seen. If a card that was at 351 or later reports a lower version, refuse and warn the user.
- Treat the old flow as a fallback that is removed once the supported firmware floor reaches 351.
