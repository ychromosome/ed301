# Ed301-v2: parameter selection and rigidity

**15 December 2026 · Project assessment.** Of the four [SafeCurves
descriptions](https://safecurves.cr.yp.to/rigid.html), *somewhat rigid* is
our provisional best fit. **The criterion remains open.** We can reconstruct
the choice within a fixed family, but cannot bound how much discretion went
into choosing that family and its filters. No independent review has confirmed
the classification. The [script input](ed301/rigid) stays `unassessed` and
the [combined result](sage-results.json) stays `False`.

This is a retrospective account, not a selection rule predating the search.
It supplements the [original parameter record](../ed301-v2.json).

## From the earlier field to the v2 field

The [v1 construction](https://github.com/ychromosome/ed301/blob/0bf9b5936737fc920d701815cf55cfd35c54d288/provenance/v2-search/reference/KURVENBERICHT_ED301-v1.md#L115)
already used 301 bits, a sparse prime, d = 301, a square coefficient
and the first qualifying counter starting at the field offset. The
[earlier numeric identifiers](https://github.com/ychromosome/g301-openssl-provider/blob/b895f46f69729c459ee032f702aa607d16ed75cd/inner-threads/src/profile.rs#L53-L57)
also document the sum 301 + 99 + 372 + 175 = 947.

The numbers below are design inputs, not mathematical requirements.
They use ordinary Hebrew letter values, including the ordinary values of
final letters. Spaces have no value. The spelling matters.

| Term | Letters in reading order, with values | Sum |
| --- | --- | ---: |
| Menorah · מנורה | 40 + 50 + 6 + 200 + 5 | 301 |
| Hanukkah (festival) · חנוכה | 8 + 50 + 6 + 20 + 5 | 89 |
| Yom Kippur · יום כיפור | 10 + 6 + 40 + 20 + 10 + 80 + 6 + 200 | 372 |
| Matmon · מטמון | 40 + 9 + 40 + 6 + 50 | 145 |

The earlier 99 referred to the lamp (חנוכיה); another spelling (חנוכייה)
gives 109. Choosing the festival instead changes the referent. It is not
a mandatory spelling correction. Keeping the earlier fourth value 175
gave two starting sums, 937 and 957. For each sign the field study
recorded the closest primes below and above the proposed integer.

| k | Starting C in 2^301 − 2^k + C | Lower prime: C | Upper prime: C |
| ---: | ---: | ---: | ---: |
| 89 | +937 | **+907** | +1081 |
| 89 | −937 | −1081 | −907 |
| 109 | +957 | +877 | +1517 |
| 109 | −957 | −1403 | −883 |

The closest replacements in this table tie at distance 30. Only +907
preserves the v1 residue 3 mod 8 among these eight entries. This is a
retrospective observation, not a documented tie-breaker. The old v1
field itself was already prime. A separate 302-bit candidate,
2^301 + 2^109 + 957, lay outside the 301-bit requirement.

For k = 89 and a positive offset, 301 + 89 + 372 = 762. Of the fourth
values considered for naming (95, 97, 145, 319), 145 was closest to
175. The resulting offset is 762 + 145 = 907. The records support
finding the number before assigning it the name Matmon. We have no
prior commitment to that name or the final sum.

[Field neighbours](evidence/field-neighbours.txt) ·
[Fourth-term offsets](evidence/field-offsets.txt) ·
[Extended list](evidence/field-extended.txt). These are numeric records
from the field study, not an exhaustive list of plausible designs.

## Four hits, two eligible under the final numerical filters

On the new field +301 is a square and −301 a nonsquare. Keeping the
magnitude of d while requiring a nonsquare therefore fixes its sign.
Keeping the magnitude was a preference, not a binding rule: 89 and 145
were also tried. For each family s = 907 + c and a = s² mod p.

| d | c | s | Bits of q / qₜ | Final numerical filters |
| ---: | ---: | ---: | ---: | :--- |
| 145 | 13201 | 14108 | 299 / 300 | No |
| 89 | 68592 | 69499 | 300 / 299 | Yes |
| −301 | 84722 | 85629 | 299 / 300 | No |
| **−301** | **246492** | **247399** | **300 / 299** | **Yes, selected** |

The initial filter required at least 299 bits on both sides. A negative
trace was tried next. The final rule requires exactly 300 bits for q:
4q ≥ 2^301, or t ≤ 908 − 2^89. This preserves the v1 argument that
a pruned signing scalar cannot produce the identity. Merely requiring
t < 0 would not imply it. Two properties of the v1 winner (maximum
embedding degree and Frobenius conductor 2) were mistakenly required
by an early audit, not by the v1 search rule. Corrected audits report
them without imposing them.

The d = 145 search was paused, not exhausted. The d = 89 result was
known when work on −301 continued. No prior rule required choosing −301
over 89. These two candidates have different traces over the same field:
they are not just different coordinate systems for one curve.

## Exploration versus confirmation

The [exploration record and archive](https://github.com/ychromosome/ed301/tree/0bf9b5936737fc920d701815cf55cfd35c54d288/provenance/v2-search)
describe work **before** the [public confirmation rule](../selection/REGELDATEI_ED301-v2.md).
Counting all recorded blocks, including work beyond the first hits:

- 7,381 raw files minus 379 matching copies give 7,002 blocks of 64.
- 448,128 positions across filter stages represent 429,376 distinct
  (d, c) pairs because some ranges overlap. These are not counts of
  freely selectable results.
- The [prerelease](https://github.com/ychromosome/ed301/releases/tag/v2-search-rule-2026-09-09)
  recorded the rule **and the expected winner** on 9 September 2026,
  18:11:30 UTC. The [confirmation run](https://github.com/ychromosome/ed301/tree/23c8feef7fd89bf0a2db0910df778f393aaf4614/provenance/phase-a/2026-09-09)
  started at 18:14:16 UTC. Its [3,858 blocks](../selection/search_result.json)
  cover c = 0 through 246911 without gaps, with one hit at 246492.
  This confirms the known choice, not a blind first selection.

## Checking s = 1 through 906

The [trace table](evidence/low-s.csv) comes from separate PARI/GP
point counts for all three families. Each row has s and one signed
trace per family. From the repository root run:

```sh
gp -fq -s 256M math/safecurves/check-low-s.gp
```

| d | Order residue (4) | Bit length (5) | Primality (6) | Total excluded |
| ---: | ---: | ---: | ---: | ---: |
| −301 | 445 | 229 | 232 | 906 |
| 89 | 452 | 238 | 216 | 906 |
| 145 | 433 | 237 | 236 | 906 |

The columns classify the **recorded** orders by first failed criterion.
The [checker](check-low-s.gp) proves exclusion without needing to certify
each rejected order exactly. For each recorded N in the Hasse interval
it verifies a curve point P with Q = [4]P nonzero and [N]Q = O.
Suppose the actual order were 4r with r prime. Then Q would have order r.
Here r ≥ (p + 1 − 2√p)/4 > 4√p, so the interval contains only one
multiple of r. Hence N would equal the actual order, and 2p + 2 − N
would be the exact twist order. But the recorded pair fails the required
order conditions in every row. Thus no qualifying curve was skipped.

For d = −301 the first positive s under the **final** rule is 247399.
Under the earlier filter it was 85629. Moving the start from 907 to 1
would not change either first hit.

## Limits of the assessment

The inherited construction, small explicit parameters and first-hit
rule support a provisional *somewhat rigid* assessment. The same
evidence does not establish that the earlier choices collectively left
little discretion. Neither the size of the constants nor the number of
recorded trials gives an upper bound on that discretion. We therefore
leave the formal result open. The [endomorphism ring](../../docs/ENDOMORPHISMS.md)
describes the selected curve, not the history of its selection.
