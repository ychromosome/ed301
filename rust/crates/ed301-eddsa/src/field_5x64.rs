//! Specialized five-limb arithmetic for `p = 2^301 - 2^89 + 907`.
//! Adapted from the v1 backend; bounds and expected values are newly derived.
//!
//! Group arithmetic uses this canonical `[u64; 5]` representation and its
//! fixed two-fold pseudo-Mersenne reduction.  The retained crypto-bigint
//! Montgomery implementation in [`crate::field`] remains the independent
//! differential oracle and supplies the variable-time-free inversion used by
//! projective encoding.  Fixed-exponent square-root ratios stay inside this
//! backend, are independently verified, and are differentially tested against
//! the Montgomery oracle.

use crypto_bigint::{Choice, CtAssign, CtEq, CtOption};
#[cfg(test)]
use crypto_bigint::{JacobiSymbol, Odd, U320};

use crate::generated_parameters as parameters;
use crate::parameters::FIELD_BYTES;

const LIMBS: usize = 5;
const TOP_BITS: u32 = 45;
const TOP_MASK: u64 = (1_u64 << TOP_BITS) - 1;
const MAX_SMALL_MULTIPLIER: u64 = parameters::MAX_SMALL_MULTIPLIER;
const _: () = assert!(parameters::SMALL_MULTIPLIER_BITS == 36);

// p in little-endian radix 2^64.
const MODULUS: [u64; LIMBS] = parameters::MODULUS_WORDS;
#[cfg(test)]
const ODD_MODULUS: Odd<U320> = U320::from_words(MODULUS)
    .to_odd()
    .expect_copied("the generated field modulus is odd");
const _: () = assert!(MODULUS[0] & 3 == 3);

// Bind the generated Euler exponent (p - 1) / 2 of the production
// nonzero-square predicate to this modulus.
const _: () = {
    let mut limb = 0;
    while limb < LIMBS {
        let next = if limb + 1 < LIMBS {
            MODULUS[limb + 1]
        } else {
            0
        };
        assert!(parameters::LEGENDRE_WORDS[limb] == ((MODULUS[limb] >> 1) | (next << 63)));
        limb += 1;
    }
};

// p - 2, used only while constructing immutable affine tables at compile time.
const INVERSION_EXPONENT: [u64; LIMBS] = parameters::INVERSION_WORDS;

// (p - 3) / 4 in little-endian limbs.  This public fixed exponent computes
// square roots of ratios for p = 3 (mod 4).
const SQRT_RATIO_EXPONENT: [u64; LIMBS] = parameters::SQRT_RATIO_WORDS;

// `Fe301::pow_p_minus_3_over_4` hard-codes the addition chain for
// (p - 3) / 4 = (2^212 - 1) * 2^87 + 226. Bind that shape to the generated
// exponent and to the modulus (4e + 3 = p), and bind the square-root
// exponent e + 1 = (p + 1) / 4 and the Euler exponent 2e + 1 = (p - 1) / 2
// that are derived from it.
const _: () = {
    let mut chain = [0_u64; LIMBS];
    let mut bit = 87;
    while bit < 87 + 212 {
        chain[bit / 64] |= 1 << (bit % 64);
        bit += 1;
    }
    chain[0] |= 226;
    let mut limb = 0;
    while limb < LIMBS {
        let previous = if limb == 0 { 0 } else { chain[limb - 1] };
        let low_bits = if limb == 0 { 3 } else { 0 };
        assert!(chain[limb] == SQRT_RATIO_EXPONENT[limb]);
        assert!(((chain[limb] << 2) | (previous >> 62) | low_bits) == MODULUS[limb]);
        assert!(
            ((chain[limb] << 1) | (previous >> 63) | (low_bits & 1))
                == parameters::LEGENDRE_WORDS[limb]
        );
        assert!((chain[limb] | (low_bits & 1)) == parameters::SQRT_WORDS[limb]);
        limb += 1;
    }
    // e is even and below 2^299, so the shifts and OR-ed low bits above
    // are exact additions without carries.
    assert!(chain[0] & 1 == 0 && chain[LIMBS - 1] >> 43 == 0);
};

/// Canonical field element in five little-endian limbs.
#[derive(Clone, Copy)]
pub(crate) struct Fe301([u64; LIMBS]);

impl Fe301 {
    pub(crate) const ZERO: Self = Self([0; LIMBS]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    pub(crate) fn from_canonical_bytes(bytes: &[u8; FIELD_BYTES]) -> CtOption<Self> {
        let mut limbs = [0_u64; LIMBS];
        let mut index = 0;
        while index < LIMBS - 1 {
            let mut encoded = [0_u8; 8];
            encoded.copy_from_slice(&bytes[index * 8..(index + 1) * 8]);
            limbs[index] = u64::from_le_bytes(encoded);
            index += 1;
        }
        let mut top = [0_u8; 8];
        top[..FIELD_BYTES - 32].copy_from_slice(&bytes[32..]);
        limbs[4] = u64::from_le_bytes(top);
        let (_, borrow) = subtract_limbs_runtime(limbs, MODULUS);
        CtOption::new(Self(limbs), Choice::from_u8_lsb(borrow as u8))
    }

    pub(crate) const fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0, 0])
    }

    pub(crate) const fn from_canonical_words(words: [u64; LIMBS]) -> Self {
        Self(words)
    }

    pub(crate) const fn canonical_words(self) -> [u64; LIMBS] {
        self.0
    }

    pub(crate) fn to_canonical_bytes(self) -> [u8; FIELD_BYTES] {
        let mut encoded = [0_u8; FIELD_BYTES];
        let mut index = 0;
        while index < LIMBS - 1 {
            encoded[index * 8..(index + 1) * 8].copy_from_slice(&self.0[index].to_le_bytes());
            index += 1;
        }
        encoded[32..].copy_from_slice(&self.0[4].to_le_bytes()[..FIELD_BYTES - 32]);
        encoded
    }

    #[inline(always)]
    pub(crate) fn add(self, rhs: Self) -> Self {
        let (sum, _) = add_limbs(self.0, rhs.0);
        Self(conditional_subtract_modulus_ct(sum))
    }

    #[inline(always)]
    pub(crate) fn sub(self, rhs: Self) -> Self {
        let (difference, borrow) = subtract_limbs_runtime(self.0, rhs.0);
        let (corrected, _) = add_limbs(difference, MODULUS);
        let mut output = difference;
        output.ct_assign(&corrected, Choice::from_u8_lsb(borrow as u8));
        Self(output)
    }

    #[inline(always)]
    pub(crate) fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline(always)]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        Self(reduce_wide(multiply_wide(self.0, rhs.0)))
    }

    /// Multiply by a small integer without routing the sparse five-limb
    /// product through the general 602-bit reducer.
    ///
    /// The group formulas use this for the two public curve constants.  For
    /// `value < 2^36`, the canonical product is below 2^337. The lazy variant
    /// is below 2^338, giving high < 2^37. One addition-only fold and one
    /// conditional subtraction suffice. The u64 argument is PUBLIC, not
    /// unrestricted.
    #[inline(always)]
    pub(crate) fn mul_small(self, value: u64) -> Self {
        assert!(
            value <= MAX_SMALL_MULTIPLIER,
            "public multiplier exceeds 36-bit bound"
        );
        Self(conditional_subtract_modulus_ct(
            reduce_small_product_unreduced(multiply_five_by_u64(self.0, value)),
        ))
    }

    #[inline(always)]
    pub(crate) fn square(self) -> Self {
        Self(reduce_wide(square_wide(self.0)))
    }

    #[inline(always)]
    pub(crate) const fn add_const(self, rhs: Self) -> Self {
        let (sum, _) = add_limbs(self.0, rhs.0);
        Self(conditional_subtract_modulus_const(sum))
    }

    #[inline(always)]
    pub(crate) const fn sub_const(self, rhs: Self) -> Self {
        let (difference, borrow) = subtract_limbs(self.0, rhs.0);
        let mask = 0_u64.wrapping_sub(borrow);
        let mut corrected = [0_u64; LIMBS];
        let mut carry = 0_u64;
        let mut index = 0;
        while index < LIMBS {
            let accumulator =
                difference[index] as u128 + (MODULUS[index] & mask) as u128 + carry as u128;
            corrected[index] = accumulator as u64;
            carry = (accumulator >> 64) as u64;
            index += 1;
        }
        Self(corrected)
    }

    #[inline(always)]
    pub(crate) const fn mul_const(self, rhs: Self) -> Self {
        Self(reduce_wide_const(multiply_wide(self.0, rhs.0)))
    }

    #[inline(always)]
    pub(crate) const fn mul_small_const(self, value: u64) -> Self {
        assert!(
            value <= MAX_SMALL_MULTIPLIER,
            "public multiplier exceeds 36-bit bound"
        );
        self.mul_const(Self::from_u64(value))
    }

    pub(crate) const fn neg_const(self) -> Self {
        Self::ZERO.sub_const(self)
    }

    #[inline(always)]
    pub(crate) const fn square_const(self) -> Self {
        Self(reduce_wide_const(square_wide(self.0)))
    }

    /// The conversion buffers and the Montgomery-form copies are wiped
    /// before returning; the library's own inversion temporaries are not
    /// under this crate's control.
    pub(crate) fn invert(self) -> CtOption<Self> {
        use zeroize::Zeroize;

        let mut encoded = self.to_canonical_bytes();
        let mut oracle =
            crate::field::FieldElement::from_canonical_bytes(&encoded).to_inner_unchecked();
        encoded.zeroize();
        let inverse = oracle.invert();
        oracle.zeroize();
        let present = inverse.is_some();
        let mut inverse_value = inverse.to_inner_unchecked();
        let mut inverse_bytes = inverse_value.to_canonical_bytes();
        inverse_value.zeroize();
        let converted = Self::from_canonical_bytes(&inverse_bytes).to_inner_unchecked();
        inverse_bytes.zeroize();
        CtOption::new(converted, present)
    }

    /// Invert a known-nonzero compile-time table denominator with Fermat's
    /// theorem.  Runtime decoding continues to use the independent
    /// Montgomery/safegcd boundary above; this fixed exponentiation exists so
    /// immutable Niels tables can be batch-normalized during const evaluation.
    pub(crate) const fn invert_const_nonzero(self) -> Self {
        self.pow_fixed_window4_const(INVERSION_EXPONENT, 301)
    }

    #[cfg(test)]
    pub(crate) fn sqrt(self) -> CtOption<Self> {
        let oracle = crate::field::FieldElement::from_canonical_bytes(&self.to_canonical_bytes())
            .to_inner_unchecked();
        let root = oracle.sqrt();
        let present = root.is_some();
        let converted = Self::from_canonical_bytes(&root.to_inner_unchecked().to_canonical_bytes())
            .to_inner_unchecked();
        CtOption::new(converted, present)
    }

    /// Fixed-exponent square root, including an explicit validity mask.
    ///
    /// The exponent is `(p + 1) / 4 = (p - 3) / 4 + 1`.
    pub(crate) fn sqrt_fixed(self) -> CtOption<Self> {
        let candidate = self.pow_p_minus_3_over_4().mul(self);
        CtOption::new(candidate, candidate.square().ct_eq(&self))
    }

    /// Public-input-only nonzero-square predicate: Euler's criterion with the
    /// fixed public exponent `(p - 1) / 2 = 2 * (p - 3) / 4 + 1`. Zero is
    /// rejected. The bound crypto-bigint 0.7.5 Jacobi symbol is not used here
    /// because its optimized path returns wrong signs for some structured
    /// inputs with at least four limbs (RustCrypto/crypto-bigint#1295). This
    /// helper must not be used for secret field elements.
    #[inline(never)] // Keep every use visible to the public-only call-site gate.
    pub(crate) fn is_nonzero_square(self) -> Choice {
        self.pow_p_minus_3_over_4()
            .square()
            .mul(self)
            .ct_eq(&Self::ONE)
    }

    /// Library Jacobi symbol, retained only as a test cross-check.
    #[cfg(test)]
    pub(crate) fn legendre(self) -> JacobiSymbol {
        U320::from_words(self.0).jacobi_symbol(&ODD_MODULUS)
    }

    /// Compute and verify a square root of `numerator / denominator`.
    ///
    /// The exponent `(p - 3) / 4` is public and fixed; its addition chain has
    /// no input-dependent control flow or table index.
    pub(crate) fn sqrt_ratio(numerator: Self, denominator: Self) -> CtOption<Self> {
        let product = numerator.mul(denominator);
        let candidate = numerator.mul(product.pow_p_minus_3_over_4());
        let is_root = candidate
            .square()
            .mul(denominator)
            .ct_eq(&numerator)
            .and(denominator.is_zero().not());
        CtOption::new(candidate, is_root)
    }

    /// Raise to the fixed public exponent `(p - 3) / 4`.
    ///
    /// The exponent is `(2^212 - 1) * 2^87 + 226`; the constant block beside
    /// [`SQRT_RATIO_EXPONENT`] binds this shape to the generated parameters.
    /// `x_k` below denotes `self^(2^k - 1)`. The straight-line chain uses 298
    /// squarings and 13 multiplications, all in the lazily reduced `[0, 2p)`
    /// domain, and canonicalises once. Every step passes a literal count;
    /// there is no table, no index and no branch other than those fixed
    /// counts, so the operation sequence is independent of the input. The
    /// four-bit window exponentiator, which needs about 70 multiplications,
    /// remains as its test oracle.
    #[inline(never)]
    fn pow_p_minus_3_over_4(self) -> Self {
        let x1 = Fe301Lazy::from_fe301(self);
        let x2 = x1.square_times_mul(1, x1);
        let x3 = x2.square_times_mul(1, x1);
        let x6 = x3.square_times_mul(3, x3);
        let x12 = x6.square_times_mul(6, x6);
        let x24 = x12.square_times_mul(12, x12);
        let x48 = x24.square_times_mul(24, x24);
        let x96 = x48.square_times_mul(48, x48);
        let x192 = x96.square_times_mul(96, x96);
        let x204 = x192.square_times_mul(12, x12);
        let x210 = x204.square_times_mul(6, x6);
        let x212 = x210.square_times_mul(2, x2);
        // (2^212 - 1) * 2^82 + 7, then * 2^4 + 1, then * 2.
        x212.square_times_mul(82, x3)
            .square_times_mul(4, x1)
            .square()
            .canonical()
    }

    /// Exponentiate by a public compile-time value using four-bit windows.
    #[cfg(test)]
    fn pow_fixed_window4(self, exponent: [u64; LIMBS], exponent_bits: usize) -> Self {
        let mut powers = [Self::ONE; 16];
        let mut index = 1;
        while index < powers.len() {
            powers[index] = powers[index - 1].mul(self);
            index += 1;
        }

        let mut result = Self::ONE;
        let mut window = exponent_bits.div_ceil(4);
        while window != 0 {
            window -= 1;
            result = result.square().square().square().square();
            let digit = ((exponent[window >> 4] >> ((window & 15) << 2)) & 15) as usize;
            if digit != 0 {
                result = result.mul(powers[digit]);
            }
        }
        result
    }

    const fn pow_fixed_window4_const(self, exponent: [u64; LIMBS], exponent_bits: usize) -> Self {
        let mut powers = [Self::ONE; 16];
        let mut index = 1;
        while index < powers.len() {
            powers[index] = powers[index - 1].mul_const(self);
            index += 1;
        }

        let mut result = Self::ONE;
        let mut window = exponent_bits.div_ceil(4);
        while window != 0 {
            window -= 1;
            result = result
                .square_const()
                .square_const()
                .square_const()
                .square_const();
            let digit = ((exponent[window >> 4] >> ((window & 15) << 2)) & 15) as usize;
            if digit != 0 {
                result = result.mul_const(powers[digit]);
            }
        }
        result
    }

    pub(crate) fn is_odd(&self) -> Choice {
        Choice::from_u8_lsb(self.0[0] as u8)
    }

    pub(crate) fn ct_eq(&self, rhs: &Self) -> Choice {
        let mut different = 0_u64;
        let mut index = 0;
        while index < LIMBS {
            different |= self.0[index] ^ rhs.0[index];
            index += 1;
        }
        different.ct_eq(&0)
    }

    pub(crate) fn is_zero(&self) -> Choice {
        self.ct_eq(&Self::ZERO)
    }

    pub(crate) fn conditional_select(when_false: Self, when_true: Self, choice: Choice) -> Self {
        let mut selected = when_false.0;
        selected.ct_assign(&when_true.0, choice);
        Self(selected)
    }
}

impl Default for Fe301 {
    fn default() -> Self {
        Self::ZERO
    }
}

// The representation is Copy and its reviewed Default is the all-zero field
// value. zeroize provides volatile writes and its optimization barrier.
impl zeroize::DefaultIsZeroes for Fe301 {}

/// Fold a sparse six-limb product below `2^338` into `[0, 2p)`.
///
/// One addition-only fold `low + high * K`, as in [`reduce_wide_unreduced`]:
/// `high < 2^37`, so `high * K < 2^126` and the sum is below
/// `2^301 + 2^126 < 2p`. Callers that need a canonical value apply one
/// conditional subtraction.
#[inline(always)]
fn reduce_small_product_unreduced(product: [u64; LIMBS + 1]) -> [u64; LIMBS] {
    let low = [
        product[0],
        product[1],
        product[2],
        product[3],
        product[4] & TOP_MASK,
    ];
    let high = [(product[4] >> TOP_BITS) | (product[5] << (64 - TOP_BITS))];
    let mut reduced = [0_u64; LIMBS];
    accumulate_fold(&low, &high, &mut reduced, FOLD_301);
    reduced
}

// 2p in little-endian radix 2^64: the offset of the lazy subtraction and the
// bound of every lazily reduced value.
const MODULUS_TIMES_TWO: [u64; LIMBS] = parameters::TWO_P_WORDS;

/// Lazily reduced field element in `[0, 2p)`.
///
/// The group formulas keep their intermediate products in this form and
/// canonicalise only the coordinates they return. The X301 ladder also keeps
/// its five private state coordinates in this domain across all 301 rounds;
/// it canonicalises only its final projective output.
#[derive(Clone, Copy)]
pub(crate) struct Fe301Lazy([u64; LIMBS]);

/// Sum or difference of two lazy values, in `[0, 4p)`.
///
/// It has no encoding or comparison API and is consumed by exactly one
/// product, square or tightening step.
#[derive(Clone, Copy)]
pub(crate) struct Fe301LazyLinear([u64; LIMBS]);

impl Fe301Lazy {
    /// RFC 7748 conditional swap over the five limbs. Derive a single
    /// full-word mask with the same CtAssign primitive as field selection.
    #[allow(dead_code, reason = "shared source: used by the X301 ladder")]
    #[inline(always)]
    pub(crate) fn conditional_swap(left: &mut Self, right: &mut Self, choice: Choice) {
        let mut mask = 0_u64;
        mask.ct_assign(&u64::MAX, choice);
        for i in 0..LIMBS {
            let swap = mask & (left.0[i] ^ right.0[i]);
            left.0[i] ^= swap;
            right.0[i] ^= swap;
        }
    }

    /// Two independent selections provide the test oracle for the swap.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn conditional_select(when_false: Self, when_true: Self, choice: Choice) -> Self {
        let mut selected = when_false.0;
        selected.ct_assign(&when_true.0, choice);
        Self(selected)
    }

    #[cfg(test)]
    pub(crate) fn assert_lazy_bound_for_test(&self) {
        assert_eq!(subtract_limbs(self.0, MODULUS_TIMES_TWO).1, 1);
    }

    #[cfg(test)]
    pub(crate) fn is_zero_representation_for_test(&self) -> bool {
        self.0 == [0; LIMBS]
    }

    #[inline(always)]
    pub(crate) const fn from_fe301(value: Fe301) -> Self {
        Self(value.0)
    }

    /// Canonicalise to `[0, p)` with one conditional subtraction.
    #[inline(always)]
    pub(crate) fn canonical(self) -> Fe301 {
        Fe301(conditional_subtract_modulus_ct(self.0))
    }

    /// Form a bounded sum below `4p` without reducing it.
    #[inline(always)]
    pub(crate) fn add_loose(self, rhs: Self) -> Fe301LazyLinear {
        let (sum, carry) = add_limbs(self.0, rhs.0);
        debug_assert_eq!(carry, 0);
        Fe301LazyLinear(sum)
    }

    /// Form `self + 2p - rhs`, a non-negative representative below `4p`.
    #[inline(always)]
    pub(crate) fn sub_loose(self, rhs: Self) -> Fe301LazyLinear {
        let (augmented, carry) = add_limbs(self.0, MODULUS_TIMES_TWO);
        debug_assert_eq!(carry, 0);
        let (difference, borrow) = subtract_limbs_runtime(augmented, rhs.0);
        debug_assert_eq!(borrow, 0);
        Fe301LazyLinear(difference)
    }

    /// Multiply two lazy values, retaining the `[0, 2p)` bound.
    #[inline(always)]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        Self(reduce_wide_unreduced(multiply_wide(self.0, rhs.0)))
    }

    /// Square a lazy value, retaining the `[0, 2p)` bound.
    #[inline(always)]
    pub(crate) fn square(self) -> Self {
        Self(reduce_wide_unreduced(square_wide(self.0)))
    }

    /// Square `count` times, then multiply by `rhs`, retaining the `[0, 2p)`
    /// bound. Callers pass a public literal count; the single out-of-line
    /// loop keeps the exponent chain compact.
    #[inline(never)]
    fn square_times_mul(self, count: u32, rhs: Self) -> Self {
        let mut value = self;
        let mut index = 0;
        while index < count {
            value = value.square();
            index += 1;
        }
        value.mul(rhs)
    }

    /// Multiply by a public value below 2^36, retaining the `[0, 2p)` bound.
    #[inline(always)]
    pub(crate) fn mul_small(self, value: u64) -> Self {
        assert!(
            value <= MAX_SMALL_MULTIPLIER,
            "public multiplier exceeds 36-bit bound"
        );
        Self(reduce_small_product_unreduced(multiply_five_by_u64(
            self.0, value,
        )))
    }

    /// Negate within [0, 2p), including the representative zero.
    /// Retained as a test oracle since the runtime path folds the negative-d term.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn neg(self) -> Self {
        Self::from_fe301(Fe301::ZERO).sub_loose(self).tighten()
    }
}

impl Default for Fe301Lazy {
    fn default() -> Self {
        Self::from_fe301(Fe301::ZERO)
    }
}

// Like Fe301, the lazy representation's reviewed Default is all zero words.
impl zeroize::DefaultIsZeroes for Fe301Lazy {}

impl Fe301LazyLinear {
    /// Multiply a value below `4p` by a PUBLIC constant below `2^32`.
    /// The product is below `2^335`, within the small reducer's `2^338`
    /// input bound; the result remains in `[0, 2p)` without tightening.
    #[allow(dead_code, reason = "shared source: used by the scaled X301 ladder")]
    #[inline(always)]
    pub(crate) fn mul_small_narrow(self, value: u64) -> Fe301Lazy {
        assert!(
            value <= u32::MAX as u64,
            "loose small multiplier exceeds 32-bit bound"
        );
        Fe301Lazy(reduce_small_product_unreduced(multiply_five_by_u64(
            self.0, value,
        )))
    }

    /// Multiply two values below `4p`, retaining a result below `2p`.
    #[inline(always)]
    pub(crate) fn mul(self, rhs: Self) -> Fe301Lazy {
        Fe301Lazy(reduce_wide_unreduced(multiply_wide(self.0, rhs.0)))
    }

    /// Multiply a value below `4p` by a lazy value below `2p`.
    /// Retained for the full-domain oracle tests.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn mul_tight(self, rhs: Fe301Lazy) -> Fe301Lazy {
        Fe301Lazy(reduce_wide_unreduced(multiply_wide(self.0, rhs.0)))
    }

    /// Square a value below `4p`, retaining a result below `2p`.
    #[inline(always)]
    pub(crate) fn square(self) -> Fe301Lazy {
        Fe301Lazy(reduce_wide_unreduced(square_wide(self.0)))
    }

    /// Bring a value below `4p` back below `2p` with one conditional
    /// subtraction of `2p`, for use as a subtrahend or as a further summand.
    #[inline(always)]
    pub(crate) fn tighten(self) -> Fe301Lazy {
        let (reduced, borrow) = subtract_limbs_runtime(self.0, MODULUS_TIMES_TWO);
        let mut output = self.0;
        output.ct_assign(&reduced, Choice::from_u8_lsb((borrow as u8) ^ 1));
        Fe301Lazy(output)
    }
}

const fn add_limbs(left: [u64; LIMBS], right: [u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut output = [0_u64; LIMBS];
    let mut carry = 0_u64;
    let mut index = 0;
    while index < LIMBS {
        let accumulator = left[index] as u128 + right[index] as u128 + carry as u128;
        output[index] = accumulator as u64;
        carry = (accumulator >> 64) as u64;
        index += 1;
    }
    (output, carry)
}

const fn subtract_limbs(left: [u64; LIMBS], right: [u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut output = [0_u64; LIMBS];
    let mut borrow = 0_u64;
    let mut index = 0;
    while index < LIMBS {
        let (difference, next_borrow) = sub_with_borrow(left[index], right[index], borrow);
        output[index] = difference;
        borrow = next_borrow;
        index += 1;
    }
    (output, borrow)
}

/// Subtract two words and an incoming 0/1 borrow using only wrapping and
/// bitwise operations.
///
/// This is the unsigned less-than identity from Hacker's Delight, section
/// 2-12.  It avoids the compiler-dependent lowering of `overflowing_sub`
/// which produced secret-tainted control flow under a previously tested Rust
/// code generator. Runtime arithmetic uses the separately checked standard
/// borrowing operation below; this identity remains for constant evaluation.
#[inline(always)]
const fn sub_with_borrow(left: u64, right: u64, borrow: u64) -> (u64, u64) {
    let first = left.wrapping_sub(right);
    let first_borrow = (((!left & right) | ((!left | right) & first)) >> 63) & 1;
    let difference = first.wrapping_sub(borrow);
    let second_borrow = (((!first & borrow) | ((!first | borrow) & difference)) >> 63) & 1;
    (difference, first_borrow | second_borrow)
}

const fn conditional_subtract_modulus_const(input: [u64; LIMBS]) -> [u64; LIMBS] {
    let (reduced, borrow) = subtract_limbs(input, MODULUS);
    let mask = 0_u64.wrapping_sub(borrow ^ 1);
    let mut output = [0_u64; LIMBS];
    let mut index = 0;
    while index < LIMBS {
        output[index] = (input[index] & !mask) | (reduced[index] & mask);
        index += 1;
    }
    output
}

#[inline(always)]
fn conditional_subtract_modulus_ct(input: [u64; LIMBS]) -> [u64; LIMBS] {
    let (reduced, borrow) = subtract_limbs_runtime(input, MODULUS);
    let mut output = input;
    output.ct_assign(&reduced, Choice::from_u8_lsb((borrow as u8) ^ 1));
    output
}

/// Runtime-only multi-limb subtraction using the standard safe borrow API.
///
/// `u64::borrowing_sub` is not yet usable in the compile-time table builder,
/// so the const path above retains the explicit bitwise identity. The current
/// Fedora Rust code generator lowers this runtime chain to `sub`/`sbb`
/// instructions without data-dependent control flow; the final binary is
/// still bound by the disassembly and secret-taint gates.
#[inline(always)]
fn subtract_limbs_runtime(left: [u64; LIMBS], right: [u64; LIMBS]) -> ([u64; LIMBS], u64) {
    let mut output = [0_u64; LIMBS];
    let mut borrow = 0_u64;
    let mut index = 0;
    while index < LIMBS {
        let (difference, next_borrow) = sub_with_borrow_runtime(left[index], right[index], borrow);
        output[index] = difference;
        borrow = next_borrow;
        index += 1;
    }
    (output, borrow)
}

#[inline(always)]
fn sub_with_borrow_runtime(left: u64, right: u64, borrow: u64) -> (u64, u64) {
    let (difference, next_borrow) = left.borrowing_sub(right, borrow != 0);
    (difference, next_borrow as u64)
}

#[inline(always)]
const fn multiply_wide(left: [u64; LIMBS], right: [u64; LIMBS]) -> [u64; LIMBS * 2] {
    let mut output = [0_u64; LIMBS * 2];
    let mut left_index = 0;
    while left_index < LIMBS {
        let mut carry = 0_u64;
        let mut right_index = 0;
        while right_index < LIMBS {
            let output_index = left_index + right_index;
            let accumulator = left[left_index] as u128 * right[right_index] as u128
                + output[output_index] as u128
                + carry as u128;
            output[output_index] = accumulator as u64;
            carry = (accumulator >> 64) as u64;
            right_index += 1;
        }
        output[left_index + LIMBS] = carry;
        left_index += 1;
    }
    output
}

#[inline(always)]
const fn multiply_five_by_u64(value: [u64; LIMBS], multiplier: u64) -> [u64; LIMBS + 1] {
    let mut output = [0_u64; LIMBS + 1];
    let mut carry = 0_u64;
    let mut index = 0;
    while index < LIMBS {
        let product = value[index] as u128 * multiplier as u128 + carry as u128;
        output[index] = product as u64;
        carry = (product >> 64) as u64;
        index += 1;
    }
    output[LIMBS] = carry;
    output
}

#[inline(always)]
const fn square_wide(value: [u64; LIMBS]) -> [u64; LIMBS * 2] {
    // OpenSSL crypto/bn/bn_sqr.c:bn_sqr_normal: double the cross products,
    // then add the diagonals. Their sum is x^2 < 2^640, so neither overflows.
    let mut output = [0_u64; LIMBS * 2];
    let mut i = 0;
    while i < LIMBS - 1 {
        let mut carry = 0_u64;
        let mut j = i + 1;
        while j < LIMBS {
            let p = value[i] as u128 * value[j] as u128 + output[i + j] as u128 + carry as u128;
            output[i + j] = p as u64;
            carry = (p >> 64) as u64;
            j += 1;
        }
        output[i + LIMBS] = carry;
        i += 1;
    }
    let mut carry = 0_u64;
    i = 0;
    while i < LIMBS * 2 {
        let next = output[i] >> 63;
        output[i] = (output[i] << 1) | carry;
        carry = next;
        i += 1;
    }
    carry = 0;
    i = 0;
    while i < LIMBS {
        let p = value[i] as u128 * value[i] as u128;
        let low = output[2 * i] as u128 + (p as u64) as u128 + carry as u128;
        output[2 * i] = low as u64;
        let high = output[2 * i + 1] as u128 + (p >> 64) + (low >> 64);
        output[2 * i + 1] = high as u64;
        carry = (high >> 64) as u64;
        i += 1;
    }
    output
}

// The original column schedule remains an independent wide-square test oracle.
#[cfg(test)]
const fn square_wide_column_oracle(value: [u64; LIMBS]) -> [u64; LIMBS * 2] {
    let mut output = [0_u64; LIMBS * 2];
    let mut accumulator = [0_u64; 3];

    accumulate_product(&mut accumulator, value[0], value[0]);
    emit_square_column(&mut output, 0, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[0], value[1]);
    emit_square_column(&mut output, 1, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[0], value[2]);
    accumulate_product(&mut accumulator, value[1], value[1]);
    emit_square_column(&mut output, 2, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[0], value[3]);
    accumulate_double_product(&mut accumulator, value[1], value[2]);
    emit_square_column(&mut output, 3, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[0], value[4]);
    accumulate_double_product(&mut accumulator, value[1], value[3]);
    accumulate_product(&mut accumulator, value[2], value[2]);
    emit_square_column(&mut output, 4, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[1], value[4]);
    accumulate_double_product(&mut accumulator, value[2], value[3]);
    emit_square_column(&mut output, 5, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[2], value[4]);
    accumulate_product(&mut accumulator, value[3], value[3]);
    emit_square_column(&mut output, 6, &mut accumulator);
    accumulate_double_product(&mut accumulator, value[3], value[4]);
    emit_square_column(&mut output, 7, &mut accumulator);
    accumulate_product(&mut accumulator, value[4], value[4]);
    emit_square_column(&mut output, 8, &mut accumulator);
    output[9] = accumulator[0];
    output
}

#[cfg(test)]
#[inline(always)]
const fn accumulate_product(accumulator: &mut [u64; 3], left: u64, right: u64) {
    let product = left as u128 * right as u128;
    accumulate_192(accumulator, product as u64, (product >> 64) as u64, 0);
}

#[cfg(test)]
#[inline(always)]
const fn accumulate_double_product(accumulator: &mut [u64; 3], left: u64, right: u64) {
    let product = left as u128 * right as u128;
    let low = product as u64;
    let high = (product >> 64) as u64;
    accumulate_192(accumulator, low << 1, (high << 1) | (low >> 63), high >> 63);
}

#[cfg(test)]
#[inline(always)]
const fn accumulate_192(accumulator: &mut [u64; 3], low: u64, middle: u64, high: u64) {
    let sum = accumulator[0] as u128 + low as u128;
    accumulator[0] = sum as u64;
    let sum = accumulator[1] as u128 + middle as u128 + (sum >> 64);
    accumulator[1] = sum as u64;
    accumulator[2] = accumulator[2]
        .wrapping_add(high)
        .wrapping_add((sum >> 64) as u64);
}

#[cfg(test)]
#[inline(always)]
const fn emit_square_column(
    output: &mut [u64; LIMBS * 2],
    column: usize,
    accumulator: &mut [u64; 3],
) {
    output[column] = accumulator[0];
    accumulator[0] = accumulator[1];
    accumulator[1] = accumulator[2];
    accumulator[2] = 0;
}

#[inline(always)]
fn reduce_wide(product: [u64; LIMBS * 2]) -> [u64; LIMBS] {
    conditional_subtract_modulus_ct(reduce_wide_unreduced(product))
}

const fn reduce_wide_const(product: [u64; LIMBS * 2]) -> [u64; LIMBS] {
    conditional_subtract_modulus_const(reduce_wide_unreduced(product))
}

/// First split on a limb boundary: 2^320 = K * 2^19 (mod p), with
/// K = 2^89 - 907. This avoids shifting five limbs across the 301-bit
/// boundary on every product. Both folds use the same unsigned carry chain.
///
/// For inputs below 4p the product is below 2^606. Its upper five limbs
/// are below 2^286, so the first fold is below 2^320 + 2^394 < 2^395.
/// The second split at bit 301 leaves a high part below 2^94. The result
/// is below 2^301 + 2^183 < 2p, as required by the lazy field operations.
#[inline(always)]
const fn reduce_wide_unreduced(product: [u64; LIMBS * 2]) -> [u64; LIMBS] {
    debug_assert!(product[LIMBS * 2 - 1] >> 30 == 0);
    let low = [product[0], product[1], product[2], product[3], product[4]];
    let high = [product[5], product[6], product[7], product[8], product[9]];
    let mut first_fold = [0_u64; 7];
    accumulate_fold(&low, &high, &mut first_fold, FOLD_320);

    let second_low = [
        first_fold[0],
        first_fold[1],
        first_fold[2],
        first_fold[3],
        first_fold[4] & TOP_MASK,
    ];
    let second_high = [
        (first_fold[4] >> TOP_BITS) | (first_fold[5] << (64 - TOP_BITS)),
        (first_fold[5] >> TOP_BITS) | (first_fold[6] << (64 - TOP_BITS)),
    ];
    let mut reduced = [0_u64; 5];
    accumulate_fold(&second_low, &second_high, &mut reduced, FOLD_301);
    reduced
}

/// Low limb of the positive fold constant K from the approved modulus.
const FOLD_CONSTANT_LOW: u64 = parameters::FOLD_LOW;
/// High limb of the positive fold constant K from the approved modulus.
const FOLD_CONSTANT_HIGH: u64 = parameters::FOLD_HIGH;
const FOLD_301: u128 = ((FOLD_CONSTANT_HIGH as u128) << 64) | FOLD_CONSTANT_LOW as u128;
const FOLD_320: u128 = FOLD_301 << (64 - TOP_BITS);
const _: () = assert!(FOLD_320 >> (64 - TOP_BITS) == FOLD_301);

// Bind K to the modulus, K = 2^301 - p, and to its generated sparse form
// 2^(64 + FOLD_SHIFT) - FOLD_SUBTRAHEND.
const _: () = {
    let (sum, carry) = add_limbs(MODULUS, [FOLD_CONSTANT_LOW, FOLD_CONSTANT_HIGH, 0, 0, 0]);
    assert!(carry == 0);
    assert!(sum[0] == 0 && sum[1] == 0 && sum[2] == 0 && sum[3] == 0);
    assert!(sum[4] == 1 << TOP_BITS);
    assert!(FOLD_CONSTANT_LOW == 0_u64.wrapping_sub(parameters::FOLD_SUBTRAHEND));
    assert!(FOLD_CONSTANT_HIGH == (1 << parameters::FOLD_SHIFT) - 1);
};

/// Compute `output = low + high * factor` with addition-only carry chains.
///
/// Every loop bound is a compile-time constant and every carry is propagated
/// through the full remaining width, so the instruction schedule is
/// independent of the operand values.
#[inline(always)]
const fn accumulate_fold<const HIGH: usize, const OUTPUT: usize>(
    low: &[u64],
    high: &[u64; HIGH],
    output: &mut [u64; OUTPUT],
    factor: u128,
) {
    let mut index = 0;
    while index < low.len() {
        output[index] = low[index];
        index += 1;
    }
    let mut carry = 0_u64;
    index = 0;
    while index < HIGH {
        let accumulator =
            output[index] as u128 + high[index] as u128 * (factor as u64) as u128 + carry as u128;
        output[index] = accumulator as u64;
        carry = (accumulator >> 64) as u64;
        index += 1;
    }
    while index < OUTPUT {
        let accumulator = output[index] as u128 + carry as u128;
        output[index] = accumulator as u64;
        carry = (accumulator >> 64) as u64;
        index += 1;
    }
    debug_assert!(carry == 0);
    carry = 0;
    index = 0;
    while index < HIGH {
        let accumulator =
            output[index + 1] as u128 + high[index] as u128 * (factor >> 64) + carry as u128;
        output[index + 1] = accumulator as u64;
        carry = (accumulator >> 64) as u64;
        index += 1;
    }
    index += 1;
    while index < OUTPUT {
        let accumulator = output[index] as u128 + carry as u128;
        output[index] = accumulator as u64;
        carry = (accumulator >> 64) as u64;
        index += 1;
    }
    debug_assert!(carry == 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::FieldElement as Oracle;
    use crate::test_support::splitmix64;

    fn oracle(value: Fe301) -> Oracle {
        Oracle::from_canonical_bytes(&value.to_canonical_bytes())
            .expect_copied("Fe301 values are canonical")
    }

    fn generated(state: &mut u64) -> Fe301 {
        let mut words = [0_u64; LIMBS];
        let mut index = 0;
        while index < LIMBS {
            words[index] = splitmix64(state);
            index += 1;
        }
        words[4] &= TOP_MASK;
        Fe301(conditional_subtract_modulus_const(words))
    }

    /// Reduce an arbitrary wide value with the independent Montgomery oracle:
    /// `value = low + high * 2^301` with both halves fed through the oracle.
    fn oracle_reduce_wide(wide: [u64; LIMBS * 2]) -> [u8; FIELD_BYTES] {
        fn oracle_from_limbs(limbs: [u64; LIMBS]) -> Oracle {
            // A raw half is below 2^301 < 2p; one conditional subtraction of
            // the long-standing helper canonicalizes it for the oracle.
            let canonical = conditional_subtract_modulus_const(limbs);
            let mut bytes = [0_u8; FIELD_BYTES];
            let mut index = 0;
            while index < FIELD_BYTES {
                bytes[index] = (canonical[index / 8] >> ((index % 8) * 8)) as u8;
                index += 1;
            }
            Oracle::from_canonical_bytes(&bytes).expect_copied("canonicalized halves are below p")
        }
        let low = [wide[0], wide[1], wide[2], wide[3], wide[4] & TOP_MASK];
        let high = [
            (wide[4] >> TOP_BITS) | (wide[5] << (64 - TOP_BITS)),
            (wide[5] >> TOP_BITS) | (wide[6] << (64 - TOP_BITS)),
            (wide[6] >> TOP_BITS) | (wide[7] << (64 - TOP_BITS)),
            (wide[7] >> TOP_BITS) | (wide[8] << (64 - TOP_BITS)),
            (wide[8] >> TOP_BITS) | (wide[9] << (64 - TOP_BITS)),
        ];
        // Canonical 2^301 mod p, generated independently from p.
        let shift_bytes = parameters::FOLD_ENCODING;
        let shift =
            Oracle::from_canonical_bytes(&shift_bytes).expect_copied("fold constant is canonical");
        let expected = oracle_from_limbs(low).add(oracle_from_limbs(high).mul(shift));
        expected.to_canonical_bytes()
    }

    #[test]
    fn wide_reduction_matches_the_montgomery_oracle_on_boundaries() {
        let top_limb_mask = (1_u64 << 26) - 1;
        let mut state = 0x4d41_4346_4f4c_4432_u64;
        let mut case_index = 0_usize;
        // 602 one-hot patterns, named boundaries, and randomized wide values,
        // all limited to the reachable product range below 2^602.
        while case_index < 50_000 {
            let mut wide = [0_u64; LIMBS * 2];
            if case_index < 602 {
                wide[case_index / 64] = 1_u64 << (case_index % 64);
            } else if case_index == 602 {
                // all reachable bits set
                let mut limb = 0;
                while limb < LIMBS * 2 {
                    wide[limb] = u64::MAX;
                    limb += 1;
                }
                wide[LIMBS * 2 - 1] = top_limb_mask;
            } else if case_index == 603 {
                wide[LIMBS * 2 - 1] = top_limb_mask;
            } else if case_index == 604 {
                // alternating bit pattern across the full reachable width
                let mut limb = 0;
                while limb < LIMBS * 2 {
                    wide[limb] = 0xaaaa_aaaa_aaaa_aaaa;
                    limb += 1;
                }
                wide[LIMBS * 2 - 1] &= top_limb_mask;
            } else if case_index == 605 {
                let mut limb = 0;
                while limb < LIMBS * 2 {
                    wide[limb] = 0x5555_5555_5555_5555;
                    limb += 1;
                }
                wide[LIMBS * 2 - 1] &= top_limb_mask;
            } else {
                let mut limb = 0;
                while limb < LIMBS * 2 {
                    wide[limb] = splitmix64(&mut state);
                    limb += 1;
                }
                wide[LIMBS * 2 - 1] &= top_limb_mask;
            }
            let reduced = conditional_subtract_modulus_const(reduce_wide_unreduced(wide));
            let via_new = Fe301(reduced).to_canonical_bytes();
            assert_eq!(
                via_new,
                oracle_reduce_wide(wide),
                "wide reduction diverged from the Montgomery oracle"
            );
            case_index += 1;
        }
    }

    #[test]
    fn nonzero_square_is_correct_on_structured_symbol_inputs() {
        use crate::test_support::decode_hex_array;

        // Both halving-symbol inputs (w, then second) of the public-key import
        // regression keys in `signature.rs`. Their repeating bit patterns made
        // the crypto-bigint 0.7.5 optimized Jacobi symbol return the wrong
        // sign (RustCrypto/crypto-bigint#1295) for the order-2q second symbols
        // and for the order-q control's w.
        let cases: [(&[u8], i8); 6] = [
            (
                b"e95af16966ff15e7476e96a46c6ec82b9737731d318d913fc5e48e7e87bf4430e5d76d65fc1e",
                1,
            ),
            (
                b"da163bb1133bb1133bb113c78ddcc88ddcc88ddcc88ddcc88ddcc88ddcc88ddcc88ddcc88d1c",
                -1,
            ),
            (
                b"449e73d66104d9e4f1afc3c8b91e7b370d4c8a7e1301c8f2401e1a94a5513b38d8d0c649ae12",
                1,
            ),
            (
                b"394416b290852c64210b59f0334afc8c123fa3c4cf28f1334afc8c123fa3c4cf28f1334afc0c",
                -1,
            ),
            (
                b"2056555555555555555555711cc7711cc7711cc7711cc7711cc7711cc7711cc7711cc7711c07",
                1,
            ),
            (
                b"16b6d3d47c6cd1fdab3b7ab84ad95c135e84d813aef4e4ce399f0b7dab3415ea7fb27619240d",
                1,
            ),
        ];
        let mut mismatches = [false; 6];
        for (index, (hex, expected)) in cases.into_iter().enumerate() {
            let value = Fe301::from_canonical_bytes(&decode_hex_array::<FIELD_BYTES>(hex))
                .expect_copied("canonical regression input");
            assert_eq!(oracle(value).legendre_euler(), expected, "oracle {index}");
            mismatches[index] = value.is_nonzero_square().to_bool() != (expected == 1);
        }
        assert_eq!(mismatches, [false; 6], "wrong nonzero-square result");
    }

    #[test]
    fn fixed_jacobi_and_square_root_match_independent_euler_oracles() {
        let mut state = 0x4841_4c56_494e_4733_u64;
        for index in 0..100_003 {
            let value = match index {
                0 => Fe301::ZERO,
                1 => Fe301::ONE,
                2 => Fe301::ONE.neg(),
                _ => {
                    let mut words = [0; LIMBS];
                    for word in &mut words {
                        *word = splitmix64(&mut state);
                    }
                    words[4] &= TOP_MASK;
                    Fe301(conditional_subtract_modulus_const(words))
                }
            };
            assert_eq!(
                i8::from(value.legendre()),
                oracle(value).legendre_euler(),
                "Jacobi {index}"
            );
            assert_eq!(
                value.is_nonzero_square().to_bool(),
                oracle(value).legendre_euler() == 1,
                "production Euler {index}"
            );
            let root = value.sqrt_fixed();
            let reference = value.sqrt();
            assert_eq!(
                root.is_some().to_bool(),
                reference.is_some().to_bool(),
                "root mask {index}"
            );
            assert_eq!(
                root.to_inner_unchecked().to_canonical_bytes(),
                reference.to_inner_unchecked().to_canonical_bytes(),
                "root candidate {index}"
            );
        }
    }

    #[test]
    fn addition_chain_matches_the_window_exponentiator_for_all_three_exponents() {
        fn check(value: Fe301, label: &str) {
            let chain = value.pow_p_minus_3_over_4();
            let window = value.pow_fixed_window4(SQRT_RATIO_EXPONENT, 299);
            assert_eq!(
                chain.to_canonical_bytes(),
                window.to_canonical_bytes(),
                "(p-3)/4 {label}"
            );
            let root = value.sqrt_fixed().to_inner_unchecked();
            let window_root = value.pow_fixed_window4(parameters::SQRT_WORDS, 299);
            assert_eq!(
                root.to_canonical_bytes(),
                window_root.to_canonical_bytes(),
                "(p+1)/4 {label}"
            );
            let window_euler = value.pow_fixed_window4(parameters::LEGENDRE_WORDS, 300);
            assert_eq!(
                value.is_nonzero_square().to_bool(),
                window_euler.ct_eq(&Fe301::ONE).to_bool(),
                "(p-1)/2 {label}"
            );
        }

        // Small values, both ends of the field, single bits and dense words,
        // then random canonical values.
        let modulus_minus = |delta: u64| Fe301::ZERO.sub(Fe301::from_u64(delta));
        for small in 0..64 {
            check(Fe301::from_u64(small), "small");
            check(modulus_minus(small + 1), "near p");
        }
        for bit in 0..301 {
            let mut words = [0_u64; LIMBS];
            words[bit / 64] = 1 << (bit % 64);
            check(
                Fe301(conditional_subtract_modulus_const(words)),
                "single bit",
            );
        }
        for word in [u64::MAX, 0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555] {
            let mut words = [word; LIMBS];
            words[4] &= TOP_MASK;
            check(Fe301(conditional_subtract_modulus_const(words)), "dense");
        }
        let mut state = 0x4144_4443_4841_494e_u64;
        for _ in 0..20_000 {
            check(generated(&mut state), "random");
        }
    }

    #[test]
    fn specialized_wide_square_retains_every_cross_product_carry() {
        fn check(words: [u64; LIMBS]) {
            let value = crypto_bigint::Uint::<LIMBS>::from_words(words);
            let (low, high) = value.widening_mul(&value);
            let mut expected = [0_u64; LIMBS * 2];
            expected[..LIMBS].copy_from_slice(&low.to_words());
            expected[LIMBS..].copy_from_slice(&high.to_words());
            assert_eq!(
                square_wide(words),
                expected,
                "wide Montgomery-library oracle"
            );
            assert_eq!(square_wide(words), multiply_wide(words, words));
            assert_eq!(square_wide(words), square_wide_column_oracle(words));
        }

        for words in [
            [0; LIMBS],
            [1; LIMBS],
            [u64::MAX; LIMBS],
            [0xaaaa_aaaa_aaaa_aaaa; LIMBS],
            [0x5555_5555_5555_5555; LIMBS],
        ] {
            check(words);
        }
        for bit in 0..LIMBS * 64 {
            let mut words = [0_u64; LIMBS];
            words[bit / 64] = 1_u64 << (bit % 64);
            check(words);
        }
        for first in 0..LIMBS {
            for second in first + 1..LIMBS {
                let mut words = [0_u64; LIMBS];
                words[first] = u64::MAX;
                words[second] = u64::MAX;
                check(words);
            }
        }
        let mut state = 0x4534_5351_5541_5245_u64;
        for _ in 0..100_000 {
            let words = core::array::from_fn(|_| splitmix64(&mut state));
            check(words);
        }
    }

    #[test]
    fn specialized_arithmetic_matches_the_montgomery_oracle() {
        let mut state = 0x4645_3330_312d_5231_u64;
        for _ in 0..10_000 {
            let left = generated(&mut state);
            let right = generated(&mut state);
            let left_oracle = oracle(left);
            let right_oracle = oracle(right);
            assert_eq!(
                left.add(right).to_canonical_bytes(),
                left_oracle.add(right_oracle).to_canonical_bytes()
            );
            assert_eq!(
                left.sub(right).to_canonical_bytes(),
                left_oracle.sub(right_oracle).to_canonical_bytes()
            );
            assert_eq!(
                left.mul(right).to_canonical_bytes(),
                left_oracle.mul(right_oracle).to_canonical_bytes()
            );
            assert_eq!(
                left.square().to_canonical_bytes(),
                left_oracle.square().to_canonical_bytes()
            );
            for multiplier in [
                0_u64,
                1,
                parameters::EDWARDS_D_MAGNITUDE,
                u32::MAX as u64,
                (u32::MAX as u64) + 1,
                parameters::EDWARDS_A,
                MAX_SMALL_MULTIPLIER,
            ] {
                assert_eq!(
                    left.mul_small(multiplier).to_canonical_bytes(),
                    left_oracle
                        .mul(Oracle::from_u64(multiplier))
                        .to_canonical_bytes()
                );
            }
        }
    }

    #[test]
    fn lazy_selection_preserves_extrema_and_zeroize_clears_all_words() {
        use zeroize::Zeroize;
        let zero = Fe301Lazy::default();
        let high = Fe301Lazy(subtract_limbs(MODULUS_TIMES_TWO, [1, 0, 0, 0, 0]).0);
        for choice in [Choice::FALSE, Choice::TRUE] {
            let mut selected = Fe301Lazy::conditional_select(zero, high, choice);
            let (mut left, mut right) = (zero, high);
            Fe301Lazy::conditional_swap(&mut left, &mut right, choice);
            assert_eq!(left.0, selected.0);
            assert_eq!(right.0, Fe301Lazy::conditional_select(high, zero, choice).0);
            Fe301Lazy::conditional_swap(&mut left, &mut right, choice);
            assert_eq!((left.0, right.0), (zero.0, high.0));
            selected.assert_lazy_bound_for_test();
            assert_eq!(selected.0, if choice.to_bool() { high.0 } else { zero.0 });
            selected.zeroize();
            assert!(selected.is_zero_representation_for_test());
        }
    }

    #[test]
    fn lazy_arithmetic_matches_the_montgomery_oracle_and_bounds() {
        fn assert_below_two_p(value: Fe301Lazy) {
            let (_, borrow) = subtract_limbs(value.0, MODULUS_TIMES_TWO);
            assert_eq!(borrow, 1, "lazy value escaped the [0, 2p) bound");
        }
        fn assert_below_four_p(value: Fe301LazyLinear) {
            let (doubled, carry) = add_limbs(MODULUS_TIMES_TWO, MODULUS_TIMES_TWO);
            assert_eq!(carry, 0);
            let (_, borrow) = subtract_limbs(value.0, doubled);
            assert_eq!(borrow, 1, "loose value escaped the [0, 4p) bound");
        }

        // Extreme operands: the largest lazy value 2p - 1 (not reachable from
        // a canonical element, so constructed directly), its loose sum
        // 4p - 2, and their products and squares.
        let mut two_p_minus_one = MODULUS_TIMES_TWO;
        two_p_minus_one[0] -= 1;
        let lazy_max = Fe301Lazy(two_p_minus_one);
        let lazy_max_oracle = oracle(lazy_max.canonical());
        let loose_max = lazy_max.add_loose(lazy_max);
        assert_below_four_p(loose_max);
        let squared = loose_max.square();
        let product = loose_max.mul(loose_max);
        let mixed = loose_max.mul_tight(lazy_max);
        let tightened = loose_max.tighten();
        let small = lazy_max.mul_small(MAX_SMALL_MULTIPLIER);
        for value in [squared, product, mixed, tightened, small] {
            assert_below_two_p(value);
        }
        let doubled_oracle = lazy_max_oracle.add(lazy_max_oracle);
        assert_eq!(
            squared.canonical().to_canonical_bytes(),
            doubled_oracle.square().to_canonical_bytes()
        );
        assert_eq!(
            product.canonical().to_canonical_bytes(),
            doubled_oracle.mul(doubled_oracle).to_canonical_bytes()
        );
        assert_eq!(
            mixed.canonical().to_canonical_bytes(),
            doubled_oracle.mul(lazy_max_oracle).to_canonical_bytes()
        );
        assert_eq!(
            tightened.canonical().to_canonical_bytes(),
            doubled_oracle.to_canonical_bytes()
        );
        assert_eq!(
            small.canonical().to_canonical_bytes(),
            lazy_max_oracle
                .mul(Oracle::from_u64(MAX_SMALL_MULTIPLIER))
                .to_canonical_bytes()
        );
        assert_eq!(
            lazy_max
                .sub_loose(lazy_max)
                .tighten()
                .canonical()
                .to_canonical_bytes(),
            Fe301::ZERO.to_canonical_bytes()
        );

        // Random operands through every lazy operation the group formulas use.
        let mut state = 0x4c41_5a59_4544_3330_u64;
        for _ in 0..10_000 {
            let left = generated(&mut state);
            let right = generated(&mut state);
            let third = generated(&mut state);
            let fourth = generated(&mut state);
            let (left_oracle, right_oracle, third_oracle, fourth_oracle) =
                (oracle(left), oracle(right), oracle(third), oracle(fourth));
            let left_lazy = Fe301Lazy::from_fe301(left);
            let right_lazy = Fe301Lazy::from_fe301(right);
            let third_lazy = Fe301Lazy::from_fe301(third);
            let fourth_lazy = Fe301Lazy::from_fe301(fourth);

            let lazy_product = left_lazy.mul(right_lazy);
            let lazy_square = third_lazy.square();
            let lazy_small = fourth_lazy.mul_small(parameters::EDWARDS_A);
            let loose_sum = lazy_product.add_loose(lazy_square);
            let loose_difference = lazy_small.sub_loose(lazy_product);
            assert_below_four_p(loose_sum);
            assert_below_four_p(loose_difference);
            let square = loose_sum.square();
            let product = loose_sum.mul(loose_difference);
            let mixed = loose_difference.mul_tight(lazy_square);
            let tight = loose_sum.tighten();
            for value in [
                lazy_product,
                lazy_square,
                lazy_small,
                square,
                product,
                mixed,
                tight,
            ] {
                assert_below_two_p(value);
            }
            let product_oracle = left_oracle.mul(right_oracle);
            let square_oracle = third_oracle.square();
            let small_oracle = fourth_oracle.mul(Oracle::from_u64(parameters::EDWARDS_A));
            let sum_oracle = product_oracle.add(square_oracle);
            let difference_oracle = small_oracle.sub(product_oracle);
            assert_eq!(
                square.canonical().to_canonical_bytes(),
                sum_oracle.square().to_canonical_bytes()
            );
            assert_eq!(
                product.canonical().to_canonical_bytes(),
                sum_oracle.mul(difference_oracle).to_canonical_bytes()
            );
            assert_eq!(
                mixed.canonical().to_canonical_bytes(),
                difference_oracle.mul(square_oracle).to_canonical_bytes()
            );
            assert_eq!(
                tight.canonical().to_canonical_bytes(),
                sum_oracle.to_canonical_bytes()
            );
        }
    }

    #[test]
    fn full_lazy_domain_matches_independent_wide_oracle() {
        fn below(left: [u64; LIMBS], right: [u64; LIMBS]) -> bool {
            subtract_limbs(left, right).1 == 1
        }

        fn random_below(state: &mut u64, bound: [u64; LIMBS]) -> [u64; LIMBS] {
            loop {
                let mut value = [0_u64; LIMBS];
                let mut index = 0;
                while index < LIMBS {
                    value[index] = splitmix64(state);
                    index += 1;
                }
                value[4] &= (1_u64 << 47) - 1;
                if below(value, bound) {
                    return value;
                }
            }
        }

        fn minus_one(mut value: [u64; LIMBS]) -> [u64; LIMBS] {
            let mut index = 0;
            loop {
                let (word, borrow) = value[index].overflowing_sub(1);
                value[index] = word;
                if !borrow {
                    return value;
                }
                index += 1;
            }
        }

        fn oracle_reduce_wide(wide: [u64; LIMBS * 2]) -> [u8; FIELD_BYTES] {
            let mut radix_bytes = [0_u8; FIELD_BYTES];
            radix_bytes[8] = 1;
            let radix =
                Oracle::from_canonical_bytes(&radix_bytes).expect_copied("2^64 is canonical");
            let mut value = Oracle::ZERO;
            let mut index = LIMBS * 2;
            while index != 0 {
                index -= 1;
                value = value.mul(radix).add(Oracle::from_u64(wide[index]));
            }
            value.to_canonical_bytes()
        }

        fn oracle_from_words(words: [u64; LIMBS]) -> Oracle {
            let mut wide = [0_u64; LIMBS * 2];
            wide[..LIMBS].copy_from_slice(&words);
            Oracle::from_canonical_bytes(&oracle_reduce_wide(wide))
                .expect_copied("wide oracle output is canonical")
        }

        fn assert_reduced_wide(wide: [u64; LIMBS * 2]) {
            let reduced = reduce_wide_unreduced(wide);
            assert!(below(reduced, MODULUS_TIMES_TWO));
            assert_eq!(
                Fe301(conditional_subtract_modulus_const(reduced)).to_canonical_bytes(),
                oracle_reduce_wide(wide)
            );
        }

        fn assert_reduced_product(left: [u64; LIMBS], right: [u64; LIMBS]) {
            let wide = multiply_wide(left, right);
            let reduced = reduce_wide_unreduced(wide);
            assert!(below(reduced, MODULUS_TIMES_TWO));
            assert_eq!(
                Fe301(conditional_subtract_modulus_const(reduced)).to_canonical_bytes(),
                oracle_from_words(left)
                    .mul(oracle_from_words(right))
                    .to_canonical_bytes()
            );
        }

        fn assert_narrow_small(left: [u64; LIMBS], multiplier: u64) {
            let reduced = Fe301LazyLinear(left).mul_small_narrow(multiplier);
            assert!(below(reduced.0, MODULUS_TIMES_TWO));
            assert_eq!(
                reduced.canonical().to_canonical_bytes(),
                oracle_from_words(left)
                    .mul(Oracle::from_u64(multiplier))
                    .to_canonical_bytes()
            );
        }

        // (2^151 - 1)(2^151 + 1) = 2^302 - 1. Splitting at bit 320
        // can leave an extra p in the lazy result, but both canonical
        // paths must return 2K - 1, just like the independent oracle.
        let wide = multiply_wide(
            [u64::MAX, u64::MAX, (1 << 23) - 1, 0, 0],
            [1, 0, 1 << 23, 0, 0],
        );
        assert_reduced_wide(wide);
        let value = 2 * FOLD_301 - 1;
        let expected = [value as u64, (value >> 64) as u64, 0, 0, 0];
        assert_eq!(reduce_wide(wide), expected);
        assert_eq!(reduce_wide_const(wide), expected);

        let (four_p, carry) = add_limbs(MODULUS_TIMES_TWO, MODULUS_TIMES_TWO);
        assert_eq!(carry, 0);
        let (three_p, carry) = add_limbs(MODULUS_TIMES_TWO, MODULUS);
        assert_eq!(carry, 0);
        let directed = [
            [0_u64; LIMBS],
            [1, 0, 0, 0, 0],
            minus_one(MODULUS),
            MODULUS,
            minus_one(MODULUS_TIMES_TWO),
            MODULUS_TIMES_TWO,
            minus_one(three_p),
            three_p,
            minus_one(four_p),
        ];
        for left in directed {
            for right in directed {
                assert_reduced_product(left, right);
            }
            for multiplier in [0, 1, 301, 1 << 31, u32::MAX as u64] {
                assert_narrow_small(left, multiplier);
            }
        }

        for bit in 0..606 {
            let mut wide = [0_u64; LIMBS * 2];
            wide[bit / 64] = 1_u64 << (bit % 64);
            assert_reduced_wide(wide);
        }

        let mut state = 0x4852_2d46_554c_4c34_u64;
        let mut narrow_state = 0x4537_4e41_5252_4f57_u64;
        for _ in 0..100_000 {
            let left = random_below(&mut state, four_p);
            let right = random_below(&mut state, four_p);
            assert_reduced_product(left, right);
            assert_narrow_small(left, splitmix64(&mut narrow_state) & u32::MAX as u64);

            let square = square_wide(left);
            let reduced_square = reduce_wide_unreduced(square);
            assert!(below(reduced_square, MODULUS_TIMES_TWO));
            assert_eq!(
                Fe301(conditional_subtract_modulus_const(reduced_square)).to_canonical_bytes(),
                oracle_from_words(left).square().to_canonical_bytes()
            );

            let lazy = random_below(&mut state, MODULUS_TIMES_TWO);
            let multiplier = splitmix64(&mut state) & MAX_SMALL_MULTIPLIER;
            let sparse = multiply_five_by_u64(lazy, multiplier);
            let reduced_small = reduce_small_product_unreduced(sparse);
            assert!(below(reduced_small, MODULUS_TIMES_TWO));
            assert_eq!(
                Fe301(conditional_subtract_modulus_const(reduced_small)).to_canonical_bytes(),
                oracle_from_words(lazy)
                    .mul(Oracle::from_u64(multiplier))
                    .to_canonical_bytes()
            );

            let tightened = Fe301LazyLinear(left).tighten();
            assert!(below(tightened.0, MODULUS_TIMES_TWO));
            let mut raw_wide = [0_u64; LIMBS * 2];
            raw_wide[..LIMBS].copy_from_slice(&left);
            assert_eq!(
                tightened.canonical().to_canonical_bytes(),
                oracle_reduce_wide(raw_wide)
            );

            let mut arbitrary_wide = [0_u64; LIMBS * 2];
            for word in &mut arbitrary_wide {
                *word = splitmix64(&mut state);
            }
            arbitrary_wide[9] &= (1_u64 << 30) - 1;
            assert_reduced_wide(arbitrary_wide);
        }
    }

    #[test]
    fn specialized_inversion_and_square_root_retain_oracle_results() {
        fn assert_inversion_paths_match(value: Fe301) {
            let safegcd = value.invert();
            if value.is_zero().to_bool() {
                assert!(safegcd.is_none().to_bool());
                return;
            }

            let safegcd = safegcd.expect_copied("a nonzero field element is invertible");
            let fermat = value.invert_const_nonzero();
            assert_eq!(
                safegcd.to_canonical_bytes(),
                fermat.to_canonical_bytes(),
                "safegcd and Fermat inversion must agree"
            );
            assert!(value.mul(safegcd).ct_eq(&Fe301::ONE).to_bool());
            assert!(value.mul(fermat).ct_eq(&Fe301::ONE).to_bool());
        }

        let mut largest = MODULUS;
        largest[0] -= 1;
        for value in [
            Fe301::ZERO,
            Fe301::ONE,
            Fe301::from_u64(2),
            Fe301::from_canonical_words(largest),
        ] {
            assert_inversion_paths_match(value);
        }

        let mut state = 0x4645_3330_312d_494e_u64;
        for _ in 0..128 {
            let value = generated(&mut state);
            assert_inversion_paths_match(value);
            let square = value.square();
            let root = square.sqrt().expect_copied("a square has a root");
            assert!(root.square().ct_eq(&square).to_bool());

            let mut denominator = generated(&mut state);
            if denominator.is_zero().to_bool() {
                denominator = Fe301::ONE;
            }

            let ratio = Fe301::sqrt_ratio(value, denominator);
            let oracle_ratio = Oracle::sqrt_ratio(oracle(value), oracle(denominator));
            assert_eq!(
                ratio.is_some().to_bool(),
                oracle_ratio.is_some().to_bool(),
                "the optimized ratio decoder must retain oracle acceptance"
            );
            if ratio.is_some().to_bool() {
                assert_eq!(
                    ratio.to_inner_unchecked().to_canonical_bytes(),
                    oracle_ratio.to_inner_unchecked().to_canonical_bytes(),
                    "the optimized fixed exponent must retain the oracle root"
                );
            }

            let numerator = square.mul(denominator);
            let ratio_root = Fe301::sqrt_ratio(numerator, denominator)
                .expect_copied("a constructed square ratio has a root");
            assert!(
                ratio_root
                    .square()
                    .mul(denominator)
                    .ct_eq(&numerator)
                    .to_bool()
            );
        }

        assert!(
            Fe301::sqrt_ratio(Fe301::ONE, Fe301::ZERO)
                .is_none()
                .to_bool()
        );
        assert!(
            Fe301::sqrt_ratio(Fe301::ZERO, Fe301::ZERO)
                .is_none()
                .to_bool()
        );
    }

    #[test]
    fn small_multiplication_const_runtime_and_lazy_negation_agree() {
        let mut largest = MODULUS;
        largest[0] -= 1;
        let mut lazy_largest = MODULUS_TIMES_TWO;
        lazy_largest[0] -= 1;
        for value in [
            Fe301::ZERO,
            Fe301::ONE,
            Fe301::from_canonical_words(largest),
        ] {
            for multiplier in [
                0,
                1,
                (1 << 32) - 1,
                1 << 32,
                parameters::EDWARDS_A,
                MAX_SMALL_MULTIPLIER,
            ] {
                assert_eq!(
                    value.mul_small(multiplier).to_canonical_bytes(),
                    value.mul_small_const(multiplier).to_canonical_bytes()
                );
            }
            assert_eq!(
                value.neg().to_canonical_bytes(),
                value.neg_const().to_canonical_bytes()
            );
        }
        for value in [Fe301Lazy::from_fe301(Fe301::ZERO), Fe301Lazy(lazy_largest)] {
            let negated = value.neg();
            assert_eq!(subtract_limbs(negated.0, MODULUS_TIMES_TWO).1, 1);
            assert_eq!(
                negated.canonical().to_canonical_bytes(),
                value.canonical().neg().to_canonical_bytes()
            );
        }
    }

    #[test]
    #[should_panic(expected = "public multiplier exceeds 36-bit bound")]
    fn small_multiplier_rejects_values_outside_the_proved_bound() {
        let _ = Fe301::ONE.mul_small(MAX_SMALL_MULTIPLIER + 1);
    }

    #[test]
    #[should_panic(expected = "public multiplier exceeds 36-bit bound")]
    fn lazy_small_multiplier_rejects_full_u64_range() {
        let _ = Fe301Lazy::from_fe301(Fe301::ONE).mul_small(u64::MAX);
    }

    #[test]
    #[should_panic(expected = "loose small multiplier exceeds 32-bit bound")]
    fn loose_small_multiplier_rejects_the_first_out_of_range_value() {
        let _ = Fe301LazyLinear([0; LIMBS]).mul_small_narrow(1_u64 << 32);
    }
}
