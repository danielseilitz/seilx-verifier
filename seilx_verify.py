"""SEILX C1 verification-only research candidate. Python 3.14; cryptography."""
import sys
sys.dont_write_bytecode = True
import argparse
import base64
import binascii
import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path

VERSION = "0.3.0"
FORMAT = "seilx-bundle/C1"
ALGORITHM = "ECDSA-P256-SHA256"
USAGE = ("Usage: python -I -B seilx_verify.py verify BUNDLE --pubkey PUBKEY\n"
         "       [--upstream UPSTREAM --upstream-pubkey UPSTREAM_PUBKEY]\n"
         "       python -I -B seilx_verify.py --help\n")
PAIR_ERROR = "USAGE_ERROR ARGUMENT_PAIR: --upstream and --upstream-pubkey must be given together"
SCOPE = ("Scope: only the checks listed above. Not established: authenticity of the underlying event, "
         "producer honesty, producer key identity, source independence, time of capture.")
LAYERS = ("[LAYER 1 STRUCTURE]   ", "[LAYER 2 HASH CHAIN]  ",
          "[LAYER 3 SIGNATURE]   ", "[LAYER 4 COMPOSITION] ")
HASH_RE = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:[0-9]{2})", re.ASCII)


class Failure(Exception):
    def __init__(self, layer, reason, detail=None):
        super().__init__(reason)
        self.layer, self.reason, self.detail = layer, reason, detail


class InputFailure(Exception):
    pass


class UsageFailure(Exception):
    pass


class JSONFailure(Exception):
    pass


class StaticParser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageFailure("USAGE_ERROR INVALID_ARGUMENTS")

    def exit(self, status=0, message=None):
        raise UsageFailure("USAGE_ERROR INVALID_ARGUMENTS")


def parse_args(argv):
    p = StaticParser(add_help=False, allow_abbrev=False, prog="seilx_verify.py")
    p.add_argument("command", choices=("verify",))
    p.add_argument("bundle")
    p.add_argument("--pubkey", required=True)
    p.add_argument("--upstream")
    p.add_argument("--upstream-pubkey")
    a = p.parse_args(argv)
    if (a.upstream is None) != (a.upstream_pubkey is None):
        raise UsageFailure(PAIR_ERROR)
    return a


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_json(raw):
    if raw.startswith(b"\xef\xbb\xbf"):
        raise JSONFailure("INVALID_ENCODING")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeError:
        raise JSONFailure("INVALID_ENCODING") from None

    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                raise JSONFailure("DUPLICATE_KEY")
            result[k] = v
        return result

    def nonfinite(_):
        raise JSONFailure("NON_FINITE_NUMBER")

    def finite_float(value):
        result = float(value)
        if not math.isfinite(result):
            raise JSONFailure("NON_FINITE_NUMBER")
        return result

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=nonfinite,
                          parse_float=finite_float)
    except JSONFailure:
        raise
    except (ValueError, RecursionError):
        raise JSONFailure("INVALID_JSON") from None


def read_file(path, reason):
    try:
        return Path(path).read_bytes()
    except (OSError, ValueError):
        raise InputFailure(reason) from None


def load_key(raw, reason, crypto):
    try:
        return crypto.serialization.load_pem_public_key(raw)
    except (ValueError, TypeError, crypto.UnsupportedAlgorithm):
        raise InputFailure(reason) from None


def is_p256(key, crypto):
    return isinstance(key, crypto.ec.EllipticCurvePublicKey) and isinstance(key.curve, crypto.ec.SECP256R1)


def valid_identifier(value):
    return (type(value) is str and 1 <= len(value) <= 256
            and all(ord(c) >= 32 and ord(c) != 127 for c in value))


def valid_timestamp(value):
    if type(value) is not str:
        return False
    m = TIME_RE.fullmatch(value)
    if not m:
        return False
    y, mo, d, h, mi, s = map(int, m.groups()[:6])
    try:
        datetime(y, mo, d, h, mi, s)
    except ValueError:
        return False
    offset = m.group(8)
    return offset == "Z" or (int(offset[1:3]) <= 23 and int(offset[4:6]) <= 59)


def strict_b64(value):
    if type(value) is not str:
        raise ValueError("base64 type")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("base64") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("base64 canonical form")
    return raw


def exact_object(value, required, optional=()):
    if type(value) is not dict:
        raise Failure(1, "TYPE_ERROR")
    if not set(required).issubset(value):
        raise Failure(1, "MISSING_MEMBER")
    if set(value) - set(required) - set(optional):
        raise Failure(1, "UNKNOWN_MEMBER")


def validate_structure(bundle):
    if type(bundle) is not dict:
        raise Failure(1, "TYPE_ERROR")
    if "format" not in bundle:
        raise Failure(1, "UNSUPPORTED_FORMAT_LEGACY")
    if bundle["format"] != FORMAT:
        raise Failure(1, "UNSUPPORTED_FORMAT")
    exact_object(bundle, ("format", "bundle_id", "timestamp", "decision_state", "hash_chain", "signature"),
                 ("external_verdicts",))
    if type(bundle["bundle_id"]) is not str:
        raise Failure(1, "TYPE_ERROR")
    if not valid_identifier(bundle["bundle_id"]):
        raise Failure(1, "INVALID_BUNDLE_ID")
    if type(bundle["timestamp"]) is not str:
        raise Failure(1, "TYPE_ERROR")
    if not valid_timestamp(bundle["timestamp"]):
        raise Failure(1, "INVALID_TIMESTAMP")
    if type(bundle["decision_state"]) is not dict:
        raise Failure(1, "TYPE_ERROR")
    if not bundle["decision_state"]:
        raise Failure(1, "EMPTY_DECISION_STATE")
    if "external_verdicts" in bundle:
        v = bundle["external_verdicts"]
        if type(v) is not list:
            raise Failure(1, "TYPE_ERROR")
        if not v:
            raise Failure(1, "EMPTY_EXTERNAL_VERDICTS")
        if any(type(x) is not dict for x in v):
            raise Failure(1, "TYPE_ERROR")
    if type(bundle["hash_chain"]) is not list:
        raise Failure(1, "TYPE_ERROR")
    for block in bundle["hash_chain"]:
        exact_object(block, ("block", "label", "hash"))
        if type(block["block"]) is not int or type(block["label"]) is not str or type(block["hash"]) is not str:
            raise Failure(1, "TYPE_ERROR")
        if HASH_RE.fullmatch(block["hash"]) is None:
            raise Failure(1, "INVALID_HASH_FORMAT")
    sig = bundle["signature"]
    if type(sig) is not dict:
        raise Failure(1, "TYPE_ERROR")
    if "signed_value" in sig:
        raise Failure(1, "SIGNED_VALUE_NOT_PERMITTED")
    exact_object(sig, ("algorithm", "key_id", "value"))
    if type(sig["algorithm"]) is not str:
        raise Failure(1, "TYPE_ERROR")
    if sig["algorithm"] != ALGORITHM:
        raise Failure(1, "INVALID_ALGORITHM")
    if type(sig["key_id"]) is not str:
        raise Failure(1, "TYPE_ERROR")
    if not valid_identifier(sig["key_id"]):
        raise Failure(1, "INVALID_KEY_ID")
    if type(sig["value"]) is not str:
        raise Failure(1, "TYPE_ERROR")
    try:
        return strict_b64(sig["value"])
    except ValueError:
        raise Failure(1, "INVALID_BASE64") from None


def recompute_chain(bundle):
    blocks = []
    def add(label, value):
        blocks.append({"block": len(blocks), "label": label, "hash": digest(canonical(value))})
    add("metadata", {k: bundle[k] for k in ("format", "bundle_id", "timestamp")})
    add("decision_state", bundle["decision_state"])
    if "external_verdicts" in bundle:
        add("external_verdicts", bundle["external_verdicts"])
    add("chain_root", {"format": FORMAT, "blocks": list(blocks)})
    return blocks


def verify_chain(bundle):
    expected = recompute_chain(bundle)
    if len(bundle["hash_chain"]) != len(expected):
        raise Failure(2, "CHAIN_MISMATCH_LENGTH")
    for actual, wanted in zip(bundle["hash_chain"], expected):
        if actual != wanted:
            raise Failure(2, "CHAIN_MISMATCH_" + wanted["label"].upper())
    return expected[-1]["hash"]


def verify_signature(signature, root, key, crypto):
    if not is_p256(key, crypto):
        raise Failure(3, "ALGORITHM_KEY_MISMATCH")
    try:
        crypto.decode_dss_signature(signature)
    except ValueError:
        raise Failure(3, "INVALID_SIGNATURE_ENCODING") from None
    try:
        key.verify(signature, root.encode("utf-8"), crypto.ec.ECDSA(crypto.hashes.SHA256()))
    except crypto.InvalidSignature:
        raise Failure(3, "SIGNATURE_NOT_VALID_FOR_COMPUTED_ROOT") from None


def require_object(value):
    if type(value) is not dict:
        raise ValueError("object")
    return value


def require_string(value):
    if type(value) is not str:
        raise ValueError("string")
    return value


def verify_composition(bundle, upstream_raw, upstream_key, crypto):
    entries = bundle.get("external_verdicts", [])
    candidates = [(i, entry) for i, entry in enumerate(entries) if entry.get("source") == "RTK-1"]
    if not candidates:
        raise Failure(4, "NO_RTK1_ENTRY")
    if len(candidates) != 1:
        raise Failure(4, "AMBIGUOUS_UPSTREAM_REFERENCE")
    i, entry = candidates[0]
    try:
        mia = require_object(entry["minimal_interoperable_artifact"])
        verdict_value = require_string(mia["verdict_value"])
        declared_hash = require_string(mia["canonical_hash"])
        declared_id = require_string(require_object(mia["signing_key"])["key_id"])
        upstream = require_object(parse_json(upstream_raw))
        content = require_object(upstream["canonical_json"])
        verdict = content["verdict"]
        upstream_hash = require_string(upstream["canonical_hash"])
        sig = require_object(upstream["signature"])
        upstream_id = require_string(sig["key_id"])
        signature = strict_b64(sig["value"])
        crypto.decode_dss_signature(signature)
    except (KeyError, ValueError, JSONFailure):
        raise Failure(4, "INVALID_UPSTREAM_STRUCTURE") from None
    if not is_p256(upstream_key, crypto):
        raise Failure(4, "UPSTREAM_KEY_MISMATCH")
    raw = canonical(content)
    try:
        upstream_key.verify(signature, raw, crypto.ec.ECDSA(crypto.hashes.SHA256()))
        signature_valid = True
    except crypto.InvalidSignature:
        signature_valid = False
    checks = {
        "verdict_match": verdict_value == verdict,
        "hash_match": declared_hash == upstream_hash == digest(raw),
        "key_id_match": declared_id == upstream_id,
        "rtk_sig_valid": signature_valid,
    }
    detail = json.dumps(checks, separators=(",", ":"), ensure_ascii=True)
    if not all(checks.values()):
        raise Failure(4, "COMPOSITION_BROKEN", detail)
    return f"INTACT entry={i} not_assessed_entries={len(entries)-1} {detail}"


def result_line(verdict, layers, reason):
    return (f"SEILX-RESULT verdict={verdict} l1={layers[0]} l2={layers[1]} "
            f"l3={layers[2]} l4={layers[3]} reason={reason}")


def run_verification(args, crypto):
    # Declared input order, before layer 1. No content is echoed on an input error.
    try:
        bundle_raw = read_file(args.bundle, "INPUT_ERROR_BUNDLE_UNREADABLE")
        public_key = load_key(read_file(args.pubkey, "INPUT_ERROR_PUBKEY_UNREADABLE"),
                              "INPUT_ERROR_PUBKEY_INVALID", crypto)
        upstream_raw = upstream_key = None
        if args.upstream is not None:
            upstream_raw = read_file(args.upstream, "INPUT_ERROR_UPSTREAM_UNREADABLE")
            upstream_key = load_key(read_file(args.upstream_pubkey, "INPUT_ERROR_UPSTREAM_PUBKEY_UNREADABLE"),
                                    "INPUT_ERROR_UPSTREAM_PUBKEY_INVALID", crypto)
    except InputFailure as exc:
        reason = exc.args[0]
        return 3, ["INPUT_ERROR " + reason, result_line("FAILED", ["NOT_RUN"] * 4, reason)]

    lines = []
    states = ["NOT_RUN"] * 4
    try:
        try:
            bundle = parse_json(bundle_raw)
        except JSONFailure as exc:
            raise Failure(1, exc.args[0]) from None
        signature = validate_structure(bundle)
        lines.append(f"SEILX VERIFIER {VERSION} ({FORMAT}) -- bundle_id=" + json.dumps(bundle["bundle_id"], ensure_ascii=True))
        states[0] = "PASS"
        lines.append(LAYERS[0] + "PASS: OK")
        root = verify_chain(bundle)
        states[1] = "PASS"
        lines.append(LAYERS[1] + "PASS: OK")
        verify_signature(signature, root, public_key, crypto)
        states[2] = "PASS"
        lines.append(LAYERS[2] + "PASS: OK")
        if args.upstream is None:
            states[3] = "NOT_ASSESSED"
            lines.append(LAYERS[3] + "NOT ASSESSED")
            composition = "NOT ASSESSED"
        else:
            detail = verify_composition(bundle, upstream_raw, upstream_key, crypto)
            states[3] = "PASS"
            lines.append(LAYERS[3] + "PASS: " + detail)
            composition = "INTACT"
        lines.extend(["VERIFIED -- INTEGRITY_CHECKS_PASSED -- COMPOSITION " + composition,
                      SCOPE, result_line("VERIFIED", states, "NONE")])
        return 0, lines
    except Failure as exc:
        states[exc.layer - 1] = "FAIL"
        suffix = " (no format field)" if exc.reason == "UNSUPPORTED_FORMAT_LEGACY" else ""
        if exc.detail is not None:
            suffix += " " + exc.detail
        lines.append(LAYERS[exc.layer - 1] + "FAIL: " + exc.reason + suffix)
        lines.append(result_line("FAILED", states, exc.reason))
        return 1, lines


def load_crypto():
    # Import inside the guarded invocation so missing dependencies do not print tracebacks.
    from types import SimpleNamespace
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    return SimpleNamespace(InvalidSignature=InvalidSignature, UnsupportedAlgorithm=UnsupportedAlgorithm,
                           hashes=hashes, serialization=serialization, ec=ec,
                           decode_dss_signature=decode_dss_signature)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # No verdict is emitted for help or usage errors. Do not echo argv.
    if argv in (["-h"], ["--help"], ["verify", "-h"], ["verify", "--help"]):
        sys.stdout.write(USAGE)
        return 0
    try:
        args = parse_args(argv)
        code, lines = run_verification(args, load_crypto())
        output = "\n".join(lines) + "\n"
    except UsageFailure as exc:
        sys.stderr.write(exc.args[0] + "\n" + USAGE)
        return 2
    except Exception:
        output, code = "INTERNAL_ERROR\n", 4
    # One buffered stdout write after computation of the verdict. Transport/OS failures
    # are not a successful verification and cannot be made atomic by this program.
    try:
        sys.stdout.write(output)
        sys.stdout.flush()
    except (OSError, UnicodeError):
        return 4
    return code


if __name__ == "__main__":
    raise SystemExit(main())
