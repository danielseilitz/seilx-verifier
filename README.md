# SEILX Verifier

## Research Prototype — Technical Review

This repository contains an early SEILX research prototype currently undergoing internal technical review.

The verifier must not be used as the sole basis for production integrity decisions, forensic conclusions, or regulatory assessments.

Verification results are limited to the specific checks implemented in the respective version. A successful verification does not, by itself, establish the authenticity of the underlying event or the independence of its evidence source.

Historical capability claims below remain subject to technical review and should not be treated as established guarantees.

## Current format and scope

Version `0.3.0` implements the `seilx-bundle/C1` research format. Its normative format and CLI contract are described in [SEILX Bundle Format C1](docs/SEILX_BUNDLE_FORMAT_C1.md). It checks structure, a recomputed hash chain, an ECDSA P-256 / SHA-256 signature under a caller-supplied public key, and optionally the specified upstream mock reference. It does not sign bundles, write reports, establish source independence, or determine the truth of an event. The verifier performs no network operations or evidence-file writes.

The commands below state the **expected** outcomes for the supplied synthetic examples; these are not assertions about external events. Use an isolated Python environment with `cryptography` installed. The intended review environment is Python 3.14.5 and cryptography 48.0.0. Run the commands from the repository root, with `python` resolving to that environment's interpreter.

## C1 examples

Standalone:

```sh
python -I -B seilx_verify.py verify examples/c1-standalone.seilx --pubkey keys/seilx-c1-example-public.pem
```

Expected exit code: `0`.

Expected final stdout line:

```text
SEILX-RESULT verdict=VERIFIED l1=PASS l2=PASS l3=PASS l4=NOT_ASSESSED reason=NONE
```

With the supplied upstream mock:

```sh
python -I -B seilx_verify.py verify examples/c1-with-upstream.seilx --pubkey keys/seilx-c1-example-public.pem --upstream examples/rtk-evidence-mock.json --upstream-pubkey test_keys/rtk_mock_public.pem
```

Expected exit code: `0`.

Expected final stdout line:

```text
SEILX-RESULT verdict=VERIFIED l1=PASS l2=PASS l3=PASS l4=PASS reason=NONE
```

These examples are synthetic. The new example producer key is for illustration only; only its public key is distributed. The reused upstream object and its public key are public mock material with no evidentiary value. Do not treat any repository test key as a trusted production credential. A PASS for composition concerns one RTK-1 entry and the supplied upstream file, not all external assertions.

## Exit codes and scope

| Exit | Meaning |
|---|---|
| 0 | All requested checks passed, or help was requested (no verdict for help). |
| 1 | Verification failure. |
| 2 | Invalid CLI usage. |
| 3 | Input file/key error. |
| 4 | Internal error; no verification conclusion. |

A successful verification prints a scope statement and a machine-readable final result. See the format document for exact fields, failure tokens and result rules.

## Limitations

- The public key supplied by the caller is the trust input. The informational `key_id` is not signed and does not authenticate a key holder. The upstream ID comparison is string equality, not proof of key identity.
- The signed timestamp is a producer assertion, not an external timestamp, time-of-capture guarantee, or proof of historical exclusivity.
- Integrity refers to the canonical representation of parsed JSON values, not the original file bytes. JSON number spellings and floating-point precision are not preserved in general. Use strings for exact monetary digits and a separate file SHA-256 when exact byte preservation is required. The canonical form is Python-specific, not RFC 8785/JCS.
- The signature under a supplied key and the checked relationships establish neither producer honesty, event authenticity, completeness, nor organizational independence. A fresh valid signature does not establish that the package existed earlier.
- Only ECDSA P-256 / SHA-256 is supported in C1. Other algorithms are outside this version's contract.
- Optional composition checks one RTK-1 reference. Other external entries are bound as content but not assessed. The separate RTK tool and historical integration documents do not define or establish C1 capabilities.
- These research checks do not establish forensic admissibility, regulatory compliance, or production fitness.

## Historical material — not C1 instructions

Versions before `0.3.0`, including tag `v0.2.0-crypto-agility`, are historical research versions. Do not use the historical verifier as an integrity authority. Earlier examples (`examples/sample-bundle.seilx`, `examples/seilx-bundle-with-upstream.seilx`, `examples/tampered-bundle.seilx`, `examples/tampered-hash-bundle.seilx`, and the corresponding historical JSON outputs and root-level copies) are historical/incompatible with C1. Old bundles without a format identifier are rejected as legacy. Historical report, signing and demo commands are not C1 commands. `REPRODUCE.md`, `rtk_verify.py`, integration material, backups, patches and earlier reports are preserved historical artifacts; they are not C1 capability claims or instructions. The presence of old public test private keys in repository history does not authenticate exclusive key control. Do not reuse them for evidence production.
