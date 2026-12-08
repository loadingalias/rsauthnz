//! The second valid form of an ECDSA P-256 signature: `s` becomes `n − s` (SEC 1, section 4.1.4). A verifier that
//! accepts both forms makes the signature malleable, so no key or identifier may derive from its bytes.

/// The order `n` of the P-256 group, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The bytes of the ML-DSA-65 signature, which a composite signature holds first.
const ML_DSA_65_BYTES: usize = 3309;

/// The composite ML-DSA-65 + ECDSA P-256 signature `signature`, with its DER `Ecdsa-Sig-Value` in its second form.
pub(crate) fn second_form(signature: &[u8]) -> Vec<u8> {
    let (ml_dsa, der) = signature.split_at(ML_DSA_65_BYTES);
    let [0x30, _, 0x02, r_len, rest @ ..] = der else {
        panic!("a DER Ecdsa-Sig-Value");
    };
    let (r, rest) = rest.split_at(usize::from(*r_len));
    let [0x02, s_len, s @ ..] = rest else {
        panic!("the s of a DER Ecdsa-Sig-Value");
    };
    assert_eq!(s.len(), usize::from(*s_len));
    let digits = s.strip_prefix(&[0]).unwrap_or(s);
    let mut value = [0; 32];
    value[32 - digits.len()..].copy_from_slice(digits);
    let (mut flipped, mut borrow) = ([0; 32], false);
    for at in (0..32).rev() {
        let (difference, first) = ORDER[at].overflowing_sub(value[at]);
        let (difference, second) = difference.overflowing_sub(u8::from(borrow));
        flipped[at] = difference;
        borrow = first || second;
    }
    let body = [&[0x02, *r_len][..], r, &integer(&flipped)].concat();
    let length = u8::try_from(body.len()).expect("a P-256 signature has a short DER length");
    [ml_dsa, &[0x30, length], &body].concat()
}

/// The DER `INTEGER` of the unsigned big-endian value `bytes`, in its shortest form.
fn integer(bytes: &[u8; 32]) -> Vec<u8> {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(31);
    let digits = &bytes[start..];
    let sign = if digits[0] >= 0x80 { &[0][..] } else { &[][..] };
    let length = u8::try_from(sign.len() + digits.len()).expect("at most 33 bytes");
    [&[0x02, length][..], sign, digits].concat()
}
