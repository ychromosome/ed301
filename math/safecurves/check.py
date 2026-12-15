#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cross-check Ed301's public SafeCurves inputs. No private-key operations."""

import argparse
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
INPUTS = HERE / "ed301"
sys.path.insert(0, str(HERE.parents[1] / "reference"))
import ed301_curve as curve  # also verifies the SHA-256 of math/ed301-v2.json


def require(condition, label):
    if not condition:
        raise ValueError(label)


def factor(n, primes):
    """Use only the supplied primes, fail on any unexplained cofactor."""
    require(n > 0, "positive integer required")
    powers = {}
    for r in primes:
        while n % r == 0:
            powers[r] = powers.get(r, 0) + 1
            n //= r
    require(n == 1, f"missing prime divisor of {n}")
    return powers


def prove_primes(path):
    # Full Lucas criterion: a unit of order n-1 implies phi(n) >= n-1.
    # No probable-prime test, external factor database or trusted large primes.
    numbers = [int(x) for x in path.read_text(encoding="ascii").split()]
    require(numbers and numbers == sorted(set(numbers)) and numbers[0] == 2, "prime list")
    proof = {2: {}}
    for n in numbers[1:]:
        divs = factor(n - 1, proof)
        for g in range(2, min(n, 10000)):
            if pow(g, n - 1, n) == 1 and all(
                pow(g, (n - 1) // r, n) != 1 for r in divs
            ):
                break
        else:
            raise ValueError(f"no Lucas witness for {n}")
        proof[n] = divs
    return proof


def embedding_degree(p, r, proof):
    require(math.gcd(p, r) == 1, "transfer")
    k = r - 1
    for v in proof[r]:
        while k % v == 0 and pow(p, k // v, r) == 1:
            k //= v
    require(k * 100 >= r - 1, "embedding degree")
    return (r - 1) // k


def check(directory):
    p, q = curve.P, curve.Q
    qt = int(curve.PARAMETERS["twist"]["q_twist_decimal"])
    t = p + 1 - 4 * q
    D = t * t - 4 * p
    proof = prove_primes(directory / "primes")
    needed = {p, 2, q, qt}
    factors = factor(-D, proof)
    needed.update(factors)
    for n in reversed(proof):
        if n in needed:
            needed.update(proof[n])
    require(needed == proof.keys(), "prime closure")
    print(f"Verified {len(proof)} primes, including p, q and q_t")

    a, d = curve.A_EDWARDS, curve.D_EDWARDS
    A, B = curve.A_MONTGOMERY, curve.B_MONTGOMERY
    require(B * (a - d) % p == 4 and A * (a - d) % p == 2 * (a + d) % p, "model")
    base = curve.PARAMETERS["basepoint"]
    P = (int(base["candidate_P_x_decimal"]), int(base["candidate_P_y_decimal"]))
    x0, y0 = curve.edwards_to_montgomery(P)
    x1, y1 = curve.edwards_to_montgomery(curve.G)
    inputs = dict(p=p, l=q, shape="montgomery", A=A, B=B, x0=x0, y0=y0,
                  x1=x1, y1=y1, rigid="unassessed")
    for name, value in inputs.items():
        require((directory / name).read_text(encoding="ascii").strip() == str(value), name)

    require(curve.H == 4 and curve.N == 4 * q and curve.verify_basepoint(), "G")
    require(curve.scalar_multiply(4, P) == curve.G, "[4]P = G")
    require(curve.scalar_multiply(2 * q, P) == curve.ORDER_2, "P has order 4q")
    require(q * q > 16 * p and D < 0 and 4 * qt == p + 1 + t, "Hasse and twist")
    print("ord(P) = 4q; [4]P = G; ord(G) = q; twist order = 4q_t")

    for r, group in ((q, "group"), (qt, "twist")):
        index = embedding_degree(p, r, proof)
        require((r - 1) // index == int(curve.PARAMETERS[group]["embedding_degree"]),
                f"{group} embedding degree")
        rho = math.log2(math.pi * r / 4) / 2
        require(rho >= 100, group + " rho")
        print(f"{group}: embedding index {index}; log2 rho {rho:.1f}")

    # Both orders are 4 times a large prime. In verify.sage's joint
    # estimate only 2 contributes, twice, not once for each curve.
    joint = math.log2(4 + math.sqrt(math.pi * q / 16))
    require(joint >= 100 and min(q, qt) > math.isqrt(q), "joint estimate")
    print(f"log2 joint estimate {joint:.1f}")

    dk = -math.prod(r for r, e in factors.items() if e % 2)
    if dk % 4 != 1:
        dk *= 4
    require(dk == int(curve.PARAMETERS["weierstrass"]["fundamental_cm_discriminant"])
            and dk < -(1 << 100), "fundamental discriminant")
    print(f"CM field discriminant: {abs(dk).bit_length()} bits")

    def chi(n):
        return pow(n, (p - 1) // 2, p)

    require(chi(a) == 1 and chi(d) == p - 1, "complete Edwards form")
    require(B != 0 and chi(A*A - 4) == p - 1, "Montgomery model")
    # In the script's short Weierstrass coordinates the root corresponding
    # to u=0 has derivative 1/B^2. The constant term must be nonzero.
    root = A * pow(3 * B, -1, p) % p
    aw = (3 - A*A) * pow(3 * B**2, -1, p) % p
    bw = (2 * A**3 - 9 * A) * pow(27 * B**3, -1, p) % p
    require((root**3 + aw*root + bw) % p == 0
            and (3 * root**2 + aw) * B**2 % p == 1, "ladder")
    require(curve.N % 2 == 0 and bw != 0, "Elligator 2 prerequisite")
    print("Complete Edwards form; Montgomery ladder; Elligator 2 prerequisite")
    print("Arithmetic checked; rigidity unassessed; no overall pass claimed.")


def compare_sage(directory):
    """Compare a separate run, including input identity and the prime list."""
    for path in INPUTS.iterdir():
        require(path.read_bytes() == (directory / path.name).read_bytes(), path.name)
    primes = (INPUTS / "primes").read_text(encoding="ascii").split()
    links = [f'<a href=proof/{n}.html>{n}</a>' for n in primes]
    require((directory / "verify-primes").read_text().splitlines() == links,
            "Sage prime list")
    expected = json.loads((HERE / "sage-results.json").read_text())
    actual = {f.name: f.read_text().rstrip("\n") for f in directory.glob("verify-*")
              if f.name != "verify-primes"}
    for key in sorted(actual.keys() | expected.keys()):
        require(key in actual and actual[key] == expected.get(key), key)
    print("Sage outputs match, including verify-safecurve = False (rigidity).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sage-results", type=Path, help="directory containing verify-*")
    args = parser.parse_args()
    check(INPUTS)
    if args.sage_results is not None:
        compare_sage(args.sage_results)
