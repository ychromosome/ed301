# Endomorphism rings of Ed301, Ed25519 and Ed448

**15 December 2026 · Mathematical addendum.** The geometric endomorphism ring
of Ed301-v2 is **ℤ[π]**, where π is its p-power Frobenius. The same equality
holds separately for the other two curves. The common property is index one,
not equality of the rings, performance or overall security.

| Curve | Frobenius conductor fπ | Possible ring conductors | Actual conductor f | Index m | Minimum degree (bit length) |
| --- | ---: | --- | ---: | ---: | ---: |
| Ed25519 | 2 | 1, 2 | 2 | 1 | 255 |
| **Ed301-v2** | **94** | **1, 2, 47, 94** | **94** | **1** | **301** |
| Ed448 | 2 | 1, 2 | 2 | 1 | 448 |

The [frozen Ed301 record](../math/ed301-v2.json) lists all four possibilities.
This note resolves that question without changing the historical file. For
the other curves we use the Edwards parameters in [RFC 8032 §5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5),
not the 4-isogenous X448 model. The ring calculations are ours.

## Reproduction

Run the [public arithmetic checks](../math/verify/endomorphism_ring.gp)
with PARI/GP 2.17.4 and the SEA data installed:

```sh
gp -fq -s 256M math/verify/endomorphism_ring.gp
```

For each curve let h be the cofactor and q the large prime subgroup order.
Set A = 2(a+d)/(a−d), B = 4/(a−d) and use
Y² = X³ + ABX² + B²X. A point with X = 1, multiplied by h, has exact
order q in each case. Since q² > 16p, the Hasse interval contains only
one multiple of q, namely hq. Thus t = p+1−hq is the trace.

## The index argument

All three curves are ordinary (p does not divide t). Write O for the
geometric endomorphism ring and O_K for the maximal order of K = ℚ(π).
Every geometric endomorphism is defined over some finite extension.
The endomorphism algebra over that extension is still imaginary quadratic,
so it commutes with π. Since πα = α⁽ᵖ⁾π and π is surjective, α is already
defined over the base field. See [MIT 18.783, Warning 13.1, Corollary 13.7
and Theorem 13.8](https://ocw.mit.edu/courses/18-783-elliptic-curves-spring-2021/6b139f926bbbe94db322ea23300b0246_MIT18_783S21_notes13.pdf#page=3).

```text
ℤ[π] ⊆ O ⊆ O_K                 t² − 4p = fπ² D_K
fπ = [O_K : ℤ[π]]              f = [O_K : O]
m  = [O : ℤ[π]] = fπ / f
```

The program verifies the square-free radicands and fundamental
discriminants D_K. In a basis 1, ω of O, write π = u + vω. Then |v| = m.
If a prime ℓ divides m, Frobenius must act as the scalar u on the full
geometric ℓ-torsion. We only need this implication.

All three curves have exactly one rational point of order two. An invertible
scalar on the 2-torsion would fix all three nonzero points. Thus 2 does not
divide m. This settles Ed25519 and Ed448. For Ed301 only 47 remains.

## Ed301: excluding 47

Modulo 47 the characteristic polynomial is (Z − 23)². A repeated root
alone does not imply scalar action. Here are three checks of the remaining
condition, each sufficient given the index argument.

1. **Division polynomial.** Scalar action would have to be [23]. Write
   X([23]P) = U(X)/V(X), using [PARI's ellxn](https://pari.math.u-bordeaux.fr/dochtml/html/Elliptic_curves.html#ellxn).
   Then X^p V(X) − U(X) must vanish at every root of ψ₄₇. This polynomial
   ψ₄₇ is square-free of degree 1,104 and coprime to V. The remainder
   has degree 1,103, and its gcd with ψ₄₇ has degree 23. It is not zero.
2. **Modular polynomial.** Scalar action would preserve every one of the
   48 cyclic subgroups of order 47, so the corresponding quotient
   j-invariants would all be rational. Instead Φ₄₇(j(E),Y) factors into
   two simple factors of degrees 1 and 47. See [Schoof, §6](https://reneschoof.github.io/ctg.pdf#page=18).
3. **Twist witness.** The quadratic twist has the same index: the curves
   are geometrically isomorphic and changing the sign of the trace leaves
   the discriminant unchanged. If 47 divided m, the twist Frobenius would
   act as [24] on its 47-torsion. Since 24^23 = 1 mod 47, all that torsion
   would be rational over the extension of degree 23.

For the third check use the twist Y² = g(X) = X³ + 2ABX² + 4B²X and the
field defined by z²³ = 2. The program checks irreducibility. With
s₀ = 2, s₁ = −t and sᵢ = −t sᵢ₋₁ − p sᵢ₋₂, the
[extension order](https://ritzenth.pages.math.cnrs.fr/web/cours/elliptic-curve-course.pdf#page=29)
N = p^23 + 1 − s₂₃ satisfies N mod 47³ = 32·47². For the point
P = (z, g(z)^((p^23+1)/4)), the program checks that Q = [N/2209]P
satisfies [47]Q ≠ O and [2209]Q = O. The entire 47-primary subgroup is
therefore cyclic of order 47², incompatible with full rational 47-torsion.

Hence m = 1 and the geometric endomorphism ring is ℤ[π].

## What the degree means

For integers u,v the [degree is the norm](https://ocw.mit.edu/courses/18-783-elliptic-curves-fall-2025/mit18_783_f25_lec12.pdf#page=3):

```text
deg(u + vπ) = (u + tv/2)² + (p − t²/4)v².
```

All three traces are even. For v ≠ 0 the minimum is attained by
π − [t/2] and its negative. For Ed301 it is 2209 times the absolute
fundamental discriminant, exactly

```text
3643199224419239102752410867686210670721740109586321715033623613071575077495240220923846523
```

“Nonscalar” here excludes integer multiplication on the geometric curve.
On rational points π acts as the identity. Neither the algebraic degree
nor the conductor measures evaluation time or security bits. This
calculation does not classify the parameter selection process.
