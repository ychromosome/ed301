#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the composition independently of the provider's framing code.

The fixed vector and generated samples contain only public verification
inputs. Use Python's affine Ed301 reference, and OpenSSL's default ML-DSA-87
without loading the composite module for that part. No production keys.
"""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
import ed301_sig

ALGORITHM = "MLDSA87-Ed301-SHAKE256"
LABEL = b"COMPSIG-MLDSA87-Ed301-SHAKE256"
COMPOSITE = ["-provider", "default", "-provider", "ed301_mldsa87"]
SPKI = bytes.fromhex("30820a5a300d060b2b0601040184856a822d0703820a4700")
ML_SPKI = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
FIXTURE = ROOT / "vectors" / "mldsa87-ed301-shake256.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def representative(message, context):
    return (b"CompositeAlgorithmSignatures2025" + LABEL + bytes([len(context)])
            + context + hashlib.shake_256(message).digest(64))


def context_args(ctx):
    return ["-pkeyopt", "hexcontext-string:" + ctx.hex()] if ctx else []


def verify(work, pub, signature, message, context, *, composite, expected):
    (work / "public.der").write_bytes(pub)
    (work / "signature.bin").write_bytes(signature)
    (work / "message.bin").write_bytes(message)
    result = subprocess.run([sys.argv[1], "pkeyutl",
                             *(COMPOSITE if composite else ["-provider", "default"]),
                             "-verify", "-rawin", "-pubin", "-keyform", "DER",
                             "-inkey", "public.der", "-sigfile", "signature.bin",
                             "-in", "message.bin", *context_args(context)],
                            cwd=work, capture_output=True, timeout=30)
    require(result.returncode == (0 if expected else 1)
            and (expected or b"Verification Failure" in result.stdout),
            f"unexpected verification result: composite={composite}, expected={expected}, "
            f"exit={result.returncode}: {result.stderr.decode(errors='replace')}")


def check(work, pub, sig, message, context):
    require(len(pub) == 2630 and len(sig) == 4703, "incorrect raw width")
    rep = representative(message, context)
    ml_pk, ml_sig = ML_SPKI + pub[:2592], sig[:4627]
    ed_pk, ed_sig = pub[2592:], sig[4627:]
    verify(work, SPKI + pub, sig, message, context, composite=True, expected=True)
    verify(work, ml_pk, ml_sig, rep, LABEL, composite=False, expected=True)
    require(ed301_sig.verify(ed_pk, rep, ed_sig), "affine Ed301 verification failed")
    verify(work, ml_pk, ml_sig, rep, b"", composite=False, expected=False)
    require(not ed301_sig.verify(ed_pk, rep, ed_sig, LABEL), "Ed301 must have an empty native context")
    for pos in (0, 4626, 4627, len(sig) - 1):
        changed = sig[:pos] + bytes([sig[pos] ^ 1]) + sig[pos + 1:]
        verify(work, SPKI + pub, changed, message, context, composite=True, expected=False)
    verify(work, SPKI + pub, sig, message + b"!", context, composite=True, expected=False)
    verify(work, SPKI + pub, sig, message, b"" if context else b"x", composite=True, expected=False)
    return hashlib.sha256(rep).hexdigest()

def sample(work, context):
    message = b"Ed301 composite verification\x00\xff"
    (work / "sample").write_bytes(message)

    def cli(*args):
        return subprocess.run([sys.argv[1], *args], cwd=work, check=True,
                              stdout=subprocess.PIPE, timeout=30).stdout

    cli("genpkey", *COMPOSITE, "-algorithm", ALGORITHM, "-out", "ephemeral.pem")
    der = cli("pkey", *COMPOSITE, "-in", "ephemeral.pem", "-pubout", "-outform", "DER")
    require(der.startswith(SPKI), "unexpected SPKI prefix")
    pub = der[len(SPKI):]
    sig = cli("pkeyutl", *COMPOSITE, "-sign", "-rawin", "-inkey", "ephemeral.pem",
              "-in", "sample", *context_args(context))
    digest = check(work, pub, sig, message, context)
    return dict(algorithm=ALGORITHM, representative_sha256=digest, message_hex=message.hex(),
                context_hex=context.hex(), public_b64=base64.b64encode(pub).decode("ascii"),
                signature_b64=base64.b64encode(sig).decode("ascii"))


def context_capture(work, path):
    records = [line for line in path.read_text(encoding="ascii").splitlines()
               if line.startswith("COMPOSITE_CONTEXT ")]
    require(len(records) == 1, "expected one composite context update record")
    _, pk, message, signature = records[0].split()
    # Pin A independently of the provider and its context readback.
    check(work, bytes.fromhex(pk), bytes.fromhex(signature), bytes.fromhex(message), b"A\x00\xff")
    print("PASS both components retain context A after a rejected update")


def tls_captures(work, path):
    seen = []
    for line in path.read_text(encoding="ascii").splitlines():
        if not line.startswith("COMPOSITE_CV "):
            continue
        _, sender, pk, tbs, signature = line.split()
        require(sender in ("S", "C"), "unexpected TLS role")
        role = b"server" if sender == "S" else b"client"
        message = bytes.fromhex(tbs)
        prefix = b" " * 64 + b"TLS 1.3, " + role + b" CertificateVerify\x00"
        require(message.startswith(prefix) and len(message) - len(prefix) in (32, 48),
                "wrong CertificateVerify input")
        # Empty outer context, not an empty label. check() also rejects a
        # nonempty application context and checks the Ed301 part separately.
        check(work, bytes.fromhex(pk), bytes.fromhex(signature), message, b"")
        seen.append(sender)
    require(seen == ["S", "S", "C"], "expected server-only and mutual TLS traces")
    print("PASS TLS CertificateVerify: server, mutual server and client, empty context")


if __name__ == "__main__":
    readers = {"--tls-log": tls_captures, "--context-log": context_capture}
    reader = readers.get(sys.argv[2]) if len(sys.argv) == 4 else None
    if reader is None and not (len(sys.argv) == 2 or (len(sys.argv) == 3 and sys.argv[2] == "--emit")):
        raise SystemExit("usage: composite_oracle.py OPENSSL [--emit | --tls-log LOG | --context-log LOG]")
    with tempfile.TemporaryDirectory(prefix="ed301-composite-") as directory:
        work = Path(directory)
        if reader is not None:
            reader(work, Path(sys.argv[3]))
        elif len(sys.argv) == 3:
            print(json.dumps(sample(work, b"\x00Ed301\xff"), indent=2))
        else:
            case = json.loads(FIXTURE.read_bytes())
            require(case["algorithm"] == ALGORITHM, "wrong fixture label")
            digest = check(work, base64.b64decode(case["public_b64"], validate=True),
                           base64.b64decode(case["signature_b64"], validate=True),
                           bytes.fromhex(case["message_hex"]), bytes.fromhex(case["context_hex"]))
            require(digest == case["representative_sha256"], "framing mismatch")
            sample(work, b"")
            sample(work, bytes(range(255)))
            print("PASS composite fixture, fresh signatures, split oracles and controls")
