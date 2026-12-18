//! Standalone 255-bit prime field `Fp` (Pasta Pallas base field) with zero
//! external elliptic-curve or Ragu dependencies.

use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// Field trait matching the surface used by `csv-vm` and `csv-wallet`.
pub trait Field: Sized + Copy + Eq {
    const ZERO: Self;
    const ONE: Self;
    fn is_zero(&self) -> bool;
    fn from_u128(v: u128) -> Self;
    fn random<F: FnMut(&mut [u8])>(fill: F) -> Self;
}

/// Pasta Pallas base field modulus:
/// `p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`
const MODULUS: [u64; 4] = [
    0x992d_30ed_0000_0001,
    0x2246_98fc_094c_f91b,
    0x0000_0000_0000_0000,
    0x4000_0000_0000_0000,
];

/// `p - 2` for Fermat inversion.
const MODULUS_MINUS_2: [u64; 4] = [
    0x992d_30ec_ffff_ffff,
    0x2246_98fc_094c_f91b,
    0x0000_0000_0000_0000,
    0x4000_0000_0000_0000,
];

/// Element of `Fp` stored in canonical little-endian 4×64-bit limbs (`< MODULUS`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Fp(pub [u64; 4]);

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fp(0x{})", to_hex(self))
    }
}

#[inline]
fn lt_limbs(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

#[inline]
fn add_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

#[inline]
fn sub_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let diff = a[i] as i128 - b[i] as i128 - borrow;
        if diff < 0 {
            out[i] = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = diff as u64;
            borrow = 0;
        }
    }
    (out, borrow != 0)
}

#[inline]
fn reduce_once(a: [u64; 4], overflow: bool) -> [u64; 4] {
    if overflow || !lt_limbs(&a, &MODULUS) {
        sub_raw(a, MODULUS).0
    } else {
        a
    }
}

fn mul_mod(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    // 512-bit product in 8 × u64 limbs
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = prod[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    // Shift-and-subtract reduction over the 512-bit product
    let mut rem = [0u64; 4];
    for bit_idx in (0..512).rev() {
        let word = bit_idx / 64;
        let bit = (prod[word] >> (bit_idx % 64)) & 1;
        let (shifted, ov) = add_raw(rem, rem);
        let mut next = shifted;
        next[0] |= bit;
        rem = reduce_once(next, ov);
    }
    rem
}

impl Fp {
    pub const ZERO: Self = Fp([0, 0, 0, 0]);
    pub const ONE: Self = Fp([1, 0, 0, 0]);

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn from_u128(v: u128) -> Self {
        Fp([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        ];
        if lt_limbs(&limbs, &MODULUS) {
            Some(Fp(limbs))
        } else {
            None
        }
    }

    pub fn from_bytes_wide(bytes: &[u8; 64]) -> Self {
        let mut rem = [0u64; 4];
        for i in (0..64).rev() {
            let byte = bytes[i];
            for b in (0..8).rev() {
                let bit = ((byte >> b) & 1) as u64;
                let (shifted, ov) = add_raw(rem, rem);
                let mut next = shifted;
                next[0] |= bit;
                rem = reduce_once(next, ov);
            }
        }
        Fp(rem)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn random<F: FnMut(&mut [u8])>(mut fill: F) -> Self {
        let mut wide = [0u8; 64];
        fill(&mut wide);
        Self::from_bytes_wide(&wide)
    }

    pub fn pow(&self, exp: [u64; 4]) -> Self {
        let mut res = Fp::ONE;
        let mut base = *self;
        for limb in exp {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    res *= base;
                }
                base *= base;
            }
        }
        res
    }

    pub fn invert(&self) -> Option<Self> {
        if self.is_zero() {
            None
        } else {
            Some(self.pow(MODULUS_MINUS_2))
        }
    }
}

impl Field for Fp {
    const ZERO: Self = Fp::ZERO;
    const ONE: Self = Fp::ONE;
    fn is_zero(&self) -> bool {
        Fp::is_zero(self)
    }
    fn from_u128(v: u128) -> Self {
        Fp::from_u128(v)
    }
    fn random<F: FnMut(&mut [u8])>(fill: F) -> Self {
        Fp::random(fill)
    }
}

impl From<u64> for Fp {
    fn from(v: u64) -> Self {
        Fp([v, 0, 0, 0])
    }
}

impl Add for Fp {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        let (s, ov) = add_raw(self.0, rhs.0);
        Fp(reduce_once(s, ov))
    }
}

impl AddAssign for Fp {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fp {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        let (d, borrow) = sub_raw(self.0, rhs.0);
        if borrow {
            Fp(add_raw(d, MODULUS).0)
        } else {
            Fp(d)
        }
    }
}

impl SubAssign for Fp {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Neg for Fp {
    type Output = Self;
    fn neg(self) -> Self {
        if self.is_zero() {
            self
        } else {
            Fp(sub_raw(MODULUS, self.0).0)
        }
    }
}

impl Mul for Fp {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Fp(mul_mod(self.0, rhs.0))
    }
}

impl MulAssign for Fp {
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// A `u64` as a field element.
pub fn fp(v: u64) -> Fp {
    Fp::from(v)
}

/// A `u128` as a field element.
pub fn fp_u128(v: u128) -> Fp {
    Fp::from_u128(v)
}

/// The value of `x` if it is below `2^128`.
pub fn to_u128(x: &Fp) -> Option<u128> {
    let bytes = x.to_bytes();
    if bytes[16..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut low = [0u8; 16];
    low.copy_from_slice(&bytes[..16]);
    Some(u128::from_le_bytes(low))
}

/// 0 or 1.
pub fn bool_fp(b: bool) -> Fp {
    if b {
        Fp::ONE
    } else {
        Fp::ZERO
    }
}

/// True if `x` is 0 or 1.
pub fn is_bool(x: &Fp) -> bool {
    *x == Fp::ZERO || *x == Fp::ONE
}

/// Big-endian hex of the canonical encoding, for display.
pub fn to_hex(x: &Fp) -> String {
    let bytes = x.to_bytes();
    bytes.iter().rev().map(|b| format!("{b:02x}")).collect()
}
