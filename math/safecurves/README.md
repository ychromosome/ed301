# Ed301-v2: SafeCurves verification

**Ten computed categories passed. The script's combined result is
`False`: rigidity is unassessed.** This is a project reproduction of
[Bernstein and Lange's verification procedure](https://safecurves.cr.yp.to/verify.html)
(page version 2013.10.13), not a listing or endorsement by SafeCurves.

The run used SageMath 10.6 on 2026-12-15 and the [Ed301-v2 parameters](../ed301-v2.json)
from [ef562a8](https://github.com/ychromosome/ed301/tree/ef562a89b4c93299a3f607b7c977c9232b3df81b).
The [input directory](ed301/) uses the Montgomery model of that same curve.
No new curve or generator was selected.

| Script flag (`verify-` omitted) | Result | Evidence |
| --- | --- | --- |
| safefield | True | Prime field, 301-bit p |
| safeeq | True | B(A² − 4) ≠ 0 modulo p |
| safebase | True | Both points on the curve, q prime, [q]G = O; [4]P = G also checked |
| saferho | True | log₂ cost estimate 149.3; threshold 100 |
| safetransfer | True | gcd(q,p) = 1; embedding degree (q − 1)/4 |
| safedisc | True | Fundamental field discriminant D_K < −2¹⁰⁰; absolute value 290 bits |
| saferigid | False | External input: `unassessed` (see below) |
| safeladder | True | Montgomery ladder available |
| safetwist | True | Cofactor 4; embedding degree (qₜ − 1)/2; twist estimate 149.3, joint estimate 148.3 |
| safecomplete | True | One rational point of exact order 2, two of exact order 4 |
| safeind | True | Elligator 2 applicable |
| **safecurve** | **False** | Conjunction of the eleven flags above |

These are curve properties and model estimates, not measured security bits.
In particular, [Elligator 2 applicability](https://safecurves.cr.yp.to/ind.html)
does not mean Ed301 or X301 implements that encoding or that ordinary public
keys look random. The ladder and completeness flags do not test provider
code, timing or protocol composition.

## Reading the comparison

The [project overview](../../README.md#safecurves-comparison) combines this run
with the published [SafeCurves tables](https://safecurves.cr.yp.to/index.html).
The reference rows are not new Sage runs. Ed25519 uses the Edwards model
birationally equivalent to Curve25519 ([RFC 7748 §4.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-4.1)).
For Ed448 the row is Ed448-Goldilocks, with d = −39081, **not** the
4-isogenous Montgomery curve used for X448 ([RFC 7748 §4.2](https://www.rfc-editor.org/rfc/rfc7748.html#section-4.2)).

- [Fields](https://safecurves.cr.yp.to/field.html),
  [traces and CM discriminants](https://safecurves.cr.yp.to/disc.html):
  bit counts use integer bit length, including for the absolute discriminant.
  The subgroup order is (p + 1 − t) divided by the curve cofactor.
- [Rho](https://safecurves.cr.yp.to/rho.html) and
  [twists](https://safecurves.cr.yp.to/twist.html): the joint estimate is
  a separate calculation, not the smaller of the two rho entries. P-256's
  twist cofactor is 3 × 5 × 13 × 179.
- [Transfers](https://safecurves.cr.yp.to/transfer.html): for a prime
  subgroup of order r, the embedding index is (r − 1) / ord_r(p).
  The threshold is at most 100. For the twist use the twist subgroup
  order and the embedding degree in the twist table.
- [Ladder](https://safecurves.cr.yp.to/ladder.html),
  [completeness](https://safecurves.cr.yp.to/complete.html) and
  [indistinguishability](https://safecurves.cr.yp.to/ind.html) refer to the
  particular tests on those pages. A “No” is not a claim that no other
  complete formulas or encodings exist.
- [Rigidity](https://safecurves.cr.yp.to/rigid.html): SafeCurves classifies
  Curve25519 and Ed448-Goldilocks as fully rigid and the two NIST curves
  as manipulatable. Ed301 has no rating from the authors.

## Why rigidity is separate

The script reads a file named [rigid](ed301/rigid), even though the input
list on the page omits it. It accepts only `fully rigid` or `somewhat rigid`.
It does not evaluate the generation history. Our [selection review](RIGIDITY.md)
finds `somewhat rigid` the closest qualitative description, but the evidence
does not establish a pass. We retain `unassessed`. This makes both flags
above false, not a finding of manipulation.

The [rule](../selection/REGELDATEI_ED301-v2.md) fixes p and d and takes
the first qualifying a = (907 + c)². The [confirmation record](../selection/search_result.json)
reports c = 246492. The search was reproducible **within that family**.
The disclosed earlier exploration included other d values and acceptance
rules. Replaying the confirmation alone does not quantify the discretion in
those earlier choices. That distinction matters for the
[SafeCurves rigidity criterion](https://safecurves.cr.yp.to/rigid.html).
This run did not repeat the parameter search.

## Inputs and second calculation

Run from the repository root with Python 3.10+ (standard library only):

```sh
python3 -IB math/safecurves/check.py
```

The [cross-check](check.py) uses the existing [affine reference](../../reference/ed301_curve.py)
and its SHA-256 pin on the parameter file. It checks all 181 primes by the
Lucas criterion using complete recursive factorizations of n − 1, separately
from Sage's Pocklington proofs. The prime list includes the divisors of p,
both group orders and t² − 4p, including factors absorbed by squares.

- `l` is q. The script's Edwards input assumes a = 1, so we use
  Bv² = u³ + Au² + u, with u = (1+y)/(1−y) and v = u/x.
- `x0,y0` are the image of the original counter-zero point P **before**
  cofactor clearing. `x1,y1` are the image of the published G.
  The Python check verifies [4]P = G, ord(G) = q and [2q]P = (0,−1)
  in Edwards coordinates. Thus P has order 4q. Since q² > 16p,
  only one multiple of q lies in the Hasse interval.
- The [existing certificate and order checks](../../docs/MATHEMATICS.md#verifying-the-claims)
  remain separate from this check. D_K is a field discriminant, not a
  determination of the endomorphism ring.

## Reproduce the Sage run

Use an empty scratch directory. The script writes proofs three directories
above the curve directory. The paths below keep those files outside the
checkout. Obtain the single code block from the linked verification page
as plain text, decode HTML entities once, expand tabs at eight-column stops
and retain one final LF. Save it as `verify.sage` in the scratch directory.
There were no algorithmic changes. Check its hash before execution.

```sh
repo=$PWD
work=$(mktemp -d)
mkdir -p "$work/proof" "$work/data/curve"
cp -R math/safecurves/ed301 "$work/data/curve/"
echo "$work"
# Put the reviewed verify.sage in that directory before continuing.
cd "$work"
echo '6e97d78bd1d25f7ad6a896c1a6c96eb8793d45dafa10d76610db1606a45d3aea  verify.sage' | sha256sum -c - || exit 1
sage verify.sage data/curve/ed301 || exit 1
python3 -IB "$repo/math/safecurves/check.py" --sage-results data/curve/ed301
```

[Recorded output](sage-results.json) contains the 48 single-value
`verify-*` files as strings without the final LF. The 49th, `verify-primes`,
is compared directly with [primes](ed301/primes). Sage produced 180 proof
pages; 2 is the initial prime. A successful comparison means the recorded
result was reproduced, **not** that the combined flag is true.
