#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run after provider-tests/run.py. Only the retained ML seed is marked.
Encrypted DER exercises encryption without PEM framing. Keep all XML errors.
Direct PEM retains the ciphertext taint baseline. Only staged PEM declassifies
ciphertext. The native signing key is not marked. Exit 2 means a new build's
Base64 count needs review, not a pass. O-5 remains open.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--openssl-prefix", type=Path, required=True)
parser.add_argument("--provider-workdir", type=Path, required=True)
parser.add_argument("--workdir", type=Path, required=True)
args = parser.parse_args()
prefix = args.openssl_prefix.resolve()
suite = args.provider_workdir.resolve()
work = args.workdir.resolve()
work.mkdir()
lib = next(prefix / d for d in ("lib64", "lib") if (prefix / d / "libcrypto.so").exists())
include = prefix / "include"
env = dict(PATH="/usr/bin:/bin", HOME=str(work), LC_ALL="C", OPENSSL_CONF="/dev/null",
           LD_LIBRARY_PATH=str(lib), OPENSSL_MODULES=str(suite / "modules"),
           ED301V2_EXPECT_OPENSSL_PREFIX=str(suite / "openssl-prefix"
                                            if (suite / "openssl-prefix").exists() else prefix))
subprocess.run([suite / "bin/provider_rand"], env=env, check=True)
version = subprocess.check_output([prefix / "bin/openssl", "version"], env=env,
                                  text=True).strip()
reference = version.split()[1] in ("3.5.8", "4.0.3")
print(f"{version} direct PEM: {'reference' if reference else 'comparison'}", flush=True)
build = dict(env, CARGO_HOME=os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
             CARGO_TARGET_DIR=str(work / "target"), CC="/usr/bin/gcc", AR="/usr/bin/ar",
             ED301_HERMETIC_PROVIDER_BUILD="1", ED301_HERMETIC_NATIVE_BUILD="1",
             OPENSSL_INCLUDE_DIR=str(include),
             OPENSSL_LIB_DIR=str(lib))
subprocess.run(["cargo", "build", "--release", "--offline", "--locked", "--manifest-path",
                root / "provider/Cargo.toml", "-p", "ed301-eddsa-provider", "--features",
                "composite-mldsa87,secret-taint-instrumentation"], env=build, check=True)
shutil.copy2(work / "target/release/libed301_eddsa_v2.so", work / "ed301_mldsa87.so")
env["OPENSSL_MODULES"] = str(work)
binary = work / "composite_secret_taint"
subprocess.run(["gcc", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                f"-I{include}", root / "provider-tests/composite_secret_taint.c",
                "-o", binary, f"-L{lib}", "-lcrypto"], env=env, check=True)


def stage(error):
    names = [f.findtext("fn") or "" for f in error.findall("stack/frame")]
    if any(n.startswith(("EVP_Encrypt", "EVP_Cipher", "PKCS8_encrypt", "PKCS12_pbe_crypt",
                         "PKCS8_set0_pbe", "PKCS5_PBKDF2")) for n in names):
        return "cipher"
    if (error.findtext("kind") == "UninitValue" and "PEM_write_bio_PKCS8" in names
            and any(n in ("EVP_EncodeUpdate", "EVP_EncodeFinal") for n in names)):
        return "base64"
    return "other"


# Empirical context count on the two reference builds; not a PKCS#8 invariant.
reference_base64 = 10
failed = review = False
for mode in ("defined", "tainted"):
    if mode == "tainted":
        env["ED301_TEST_TAINT_ML_SEED"] = "1"
    for case in ("sign", "der", "pem", "staged-pem"):
        direct = mode == "tainted" and case == "pem"
        samples = 8 if case == "sign" else 1
        counts = dict(base64=0, cipher=0, other=0)
        for i in range(samples):
            log = work / f"{mode}-{case}-{i+1}.xml"
            cmd = ["valgrind", "--tool=memcheck", "--vgdb=no", "--enable-debuginfod=no",
                   "--error-exitcode=99", "--track-origins=yes", "--leak-check=no",
                   "--num-callers=32", "--xml=yes", f"--xml-file={log}", binary, mode]
            if case != "sign":
                cmd.append(case)
            result = subprocess.run(cmd, env=env, text=True, stdout=subprocess.PIPE, timeout=300)
            report = ET.parse(log)
            errors = report.findall("error")
            for error in errors:
                counts[stage(error)] += 1
            if (result.returncode != (99 if errors else 0)
                    or counts["cipher"] or counts["other"] or (errors and not direct)
                    or report.findtext("status[last()]/state") != "FINISHED"
                    or result.stdout.strip() != f"PASS composite retained-seed {mode}"):
                failed = True
                print(f"FAIL {log} exit={result.returncode}")
            elif direct and counts["base64"] != reference_base64:
                if reference:
                    failed = True
                else:
                    review = True
                print(f"{'FAIL' if reference else 'REVIEW'} direct PEM: "
                      f"expected {reference_base64}, got {counts['base64']}; "
                      f"exit={result.returncode} raw={log}")
            elif direct:
                print(f"OBSERVED public-ciphertext-Taint exit=99 raw={log}")
            elif case == "staged-pem":
                print(f"DER and ciphertext V-bits before declassification: {mode} exit=0")
        print(f"{mode} {case} samples={samples} contexts={counts}", flush=True)
print("O-5 open: no full-chain constant-time proof")
raise SystemExit(1 if failed else 2 if review else 0)
