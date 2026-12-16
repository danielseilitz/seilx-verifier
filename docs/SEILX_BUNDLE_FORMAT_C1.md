# SEILX Bundle Format C1

Version `0.3.0` — research verifier contract. This document describes the intended checks, not certification or a claim that events occurred.

## 1. Data model

A bundle is a UTF-8 JSON object, without BOM, duplicate member names (including nested objects), trailing non-whitespace content, or non-finite numbers. Non-standard numeric constants and numbers that parse to a non-finite float are rejected.

| Member | Required type and rule |
|---|---|
| `format` | String, exactly `seilx-bundle/C1` |
| `bundle_id` | String, 1–256 characters; no U+0000–U+001F or U+007F |
| `timestamp` | String; date-time rule below |
| `decision_state` | Non-empty object |
| `external_verdicts` | Optional non-empty array of objects |
| `hash_chain` | Array of chain-block objects |
| `signature` | Signature object |

No other top-level members are allowed. Nested decision and external data may contain JSON values (objects, arrays, strings, integers, finite numbers, booleans and null). A boolean is not an integer for typed fields. The timestamp uses ASCII digits and upper-case `T`, followed by seconds, optionally a fraction of 1–6 digits, and upper-case `Z` or a signed `HH:MM` offset. Years 0001–9999 and valid Gregorian calendar dates are permitted; hours 00–23, minutes and seconds 00–59, offset hours 00–23 and minutes 00–59. Leap seconds are not accepted. The original timestamp string is bound as a producer assertion.

## 2. Canonicalization and chain

`canon(x)` means Python `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)` encoded as UTF-8, applied to parsed values. `H(b)` means `sha256:` followed by the lowercase hexadecimal SHA-256 of bytes `b`.

Each block has exactly `block` (integer index, not boolean), `label` (string), and `hash` (string `sha256:` plus 64 lowercase hexadecimal characters). The verifier recomputes all blocks and requires exact equality in length, order, indices, labels and hashes.

| Index | Label | Hash |
|---|---|---|
| 0 | `metadata` | `H(canon({"format": format, "bundle_id": bundle_id, "timestamp": timestamp}))` |
| 1 | `decision_state` | `H(canon(decision_state))` |
| 2, if present | `external_verdicts` | `H(canon(external_verdicts))` |
| Last | `chain_root` | `H(canon({"format": format, "blocks": preceding_blocks}))` |

`preceding_blocks` is the ordered list of fully recomputed preceding block objects. The chain has three blocks without external verdicts, four with them.

The signature object has exactly `algorithm` (`ECDSA-P256-SHA256`), `key_id` (string, same character rules as `bundle_id`, informational), and `value` (canonical standard padded Base64 encoding of a DER ECDSA signature). The signed message is the UTF-8 byte sequence of the recomputed root hash string. The public key must be a P-256 EC public key supplied as PEM. Bundle-supplied alternative signed values are not accepted. `key_id` is not part of the signed root or proof of key identity.

## 3. Optional composition

Supply both upstream arguments or neither. Exactly one `external_verdicts` entry with `source` equal to `RTK-1` is required when composition is requested. Zero or multiple candidates fail. The candidate must include object `minimal_interoperable_artifact` containing string `verdict_value`, string `canonical_hash`, and object `signing_key` with string `key_id`. The upstream JSON object must contain object `canonical_json` with member `verdict`, string `canonical_hash`, and object `signature` with string `key_id` and canonical Base64 DER signature `value`. Its public key must be EC P-256. The upstream JSON follows the same parsing rules.

The four checks are: candidate verdict equals upstream canonical verdict; candidate and upstream hashes equal the recomputed `H(canon(canonical_json))`; asserted key IDs match as strings; upstream signature verifies against `canon(canonical_json)` using the supplied P-256 public key. The output states the zero-based checked entry index, number of other entries not assessed and the four boolean results. Other entries are bound content only. A PASS is not a judgment about upstream trust, the producer or any underlying event.

## 4. Output contract

The verification command prints a JSON-escaped `bundle_id` in its header when structure is valid. User-controlled text does not appear on status lines. Layer statuses and the scope statement precede the final machine-readable line. Exit 0, 1 or 3 requires exactly one final result line with single ASCII spaces, in the form:

```text
SEILX-RESULT verdict=<VERIFIED|FAILED> l1=<PASS|FAIL|NOT_RUN> l2=<PASS|FAIL|NOT_RUN> l3=<PASS|FAIL|NOT_RUN> l4=<PASS|FAIL|NOT_ASSESSED|NOT_RUN> reason=<TOKEN>
```

| Exit | Verdict | l1 | l2 | l3 | l4 | Reason |
|---|---|---|---|---|---|---|
| 0 | VERIFIED | PASS | PASS | PASS | NOT_ASSESSED | NONE |
| 0 | VERIFIED | PASS | PASS | PASS | PASS | NONE |
| 1 | FAILED | FAIL | NOT_RUN | NOT_RUN | NOT_RUN | L1 token |
| 1 | FAILED | PASS | FAIL | NOT_RUN | NOT_RUN | L2 token |
| 1 | FAILED | PASS | PASS | FAIL | NOT_RUN | L3 token |
| 1 | FAILED | PASS | PASS | PASS | FAIL | L4 token |
| 3 | FAILED | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | Input token |

`NOT_ASSESSED` denotes a composition check not requested; `NOT_RUN` denotes a check not performed due to an earlier failure. A help request returns 0 with static usage, no verdict. Usage errors return 2 with fixed stderr diagnostics and no result line. Internal errors return 4 with `INTERNAL_ERROR` and no verdict. Output transport failures are not successful verifications; incomplete or inconsistent output must not be interpreted as a verdict.

### Reason tokens

- L1: `INVALID_ENCODING`, `INVALID_JSON`, `DUPLICATE_KEY`, `NON_FINITE_NUMBER`, `UNSUPPORTED_FORMAT_LEGACY`, `UNSUPPORTED_FORMAT`, `MISSING_MEMBER`, `UNKNOWN_MEMBER`, `TYPE_ERROR`, `EMPTY_DECISION_STATE`, `EMPTY_EXTERNAL_VERDICTS`, `INVALID_BUNDLE_ID`, `INVALID_TIMESTAMP`, `INVALID_HASH_FORMAT`, `SIGNED_VALUE_NOT_PERMITTED`, `INVALID_ALGORITHM`, `INVALID_KEY_ID`, `INVALID_BASE64`.
- L2: `CHAIN_MISMATCH_LENGTH`, `CHAIN_MISMATCH_METADATA`, `CHAIN_MISMATCH_DECISION_STATE`, `CHAIN_MISMATCH_EXTERNAL_VERDICTS`, `CHAIN_MISMATCH_CHAIN_ROOT`.
- L3: `ALGORITHM_KEY_MISMATCH`, `INVALID_SIGNATURE_ENCODING`, `SIGNATURE_NOT_VALID_FOR_COMPUTED_ROOT`.
- L4: `COMPOSITION_BROKEN`, `NO_RTK1_ENTRY`, `AMBIGUOUS_UPSTREAM_REFERENCE`, `INVALID_UPSTREAM_STRUCTURE`, `UPSTREAM_KEY_MISMATCH`.
- Input: `INPUT_ERROR_BUNDLE_UNREADABLE`, `INPUT_ERROR_PUBKEY_UNREADABLE`, `INPUT_ERROR_PUBKEY_INVALID`, `INPUT_ERROR_UPSTREAM_UNREADABLE`, `INPUT_ERROR_UPSTREAM_PUBKEY_UNREADABLE`, `INPUT_ERROR_UPSTREAM_PUBKEY_INVALID`.

Input files are read and keys parsed before L1 in the declared input order. L1 validates encoding, parsing, format, member presence and types. L2 checks length, then compares each block in order. L3 checks key type, signature encoding and signature validity. L4 is optional. No failed check is a finding about the cause of the mismatch.

Every successful verification prints:

> Scope: only the checks listed above. Not established: authenticity of the underlying event, producer honesty, producer key identity, source independence, time of capture.

## 5. Boundaries

The signed content is the canonical representation of **parsed values**, not the original file bytes. Whitespace, member order, escape style and numeric spelling are not covered in general. For example `100.0` and `1e2` canonicalize as `100.0`; integer `100` is distinct. Non-integer values use finite binary64 floating-point precision. Use strings for exact monetary digits; record the original file's own SHA-256 separately for byte-level preservation. The canonicalization is not RFC 8785/JCS and is not guaranteed interoperable across languages. The public keys are caller trust inputs; neither a supplied key nor an informational key ID authenticates a person or source. The timestamp is an assertion, not an independently established capture time. The verifier is not a general evidence authority, a production security certification, a source-completeness test, or a forensic-admissibility determination.
