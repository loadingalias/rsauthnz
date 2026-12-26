//! A key pair for each signature algorithm of the cells, on rscrypto alone.

#[path = "../tests/support/jwk.rs"]
mod jwk;

use rsauthnz::cose::{Key, PublicKey, TrustedKey};
use rsauthnz::crypto::Algorithm;
use rscrypto::auth::{
    EcdsaP256SecretKey, EcdsaP256Signature, Ed25519SecretKey, Ed25519Signature, MlDsa65, MlDsa65EcdsaP256,
    MlDsa65EcdsaP256Signature, MlDsa65Signature,
};
use rscrypto::{RsaPkcs1v15Profile, RsaPrivateKey, RsaPrivateKeyParts, RsaPublicKeyPolicy};

use crate::site::base64url;

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;
type Verify = Box<dyn Fn(&[u8], &[u8])>;

pub(crate) struct Pair {
    /// Makes the trusted key. It remembers no signature yet, so its first check of each one is a full check.
    pub(crate) key: Box<dyn Fn() -> TrustedKey>,
    /// The encoding of an Ed25519 or a composite public key, or no byte for an algorithm whose cells do not need it.
    pub(crate) public: Vec<u8>,
    /// The public key as a JWK with the `kid` `k1`, or an empty text for an algorithm that no JWT cell has.
    pub(crate) jwk: String,
    pub(crate) sign: Sign,
    /// The floor: the verification of rscrypto with the key state that `key` holds.
    pub(crate) verify: Verify,
}

impl Pair {
    pub(crate) fn new(algorithm: Algorithm) -> Self {
        let trusted = move |public: PublicKey<'_>| {
            let key = Key {
                kid: None,
                alg: None,
                public,
            };
            TrustedKey::new(algorithm, &key).expect("a key of the algorithm")
        };
        match algorithm {
            Algorithm::Ed25519 => {
                let secret = Ed25519SecretKey::from_bytes([1; 32]);
                let public = secret.public_key();
                Self {
                    key: Box::new(move || trusted(PublicKey::Ed25519(public.as_bytes()))),
                    public: public.as_bytes().to_vec(),
                    jwk: String::new(),
                    sign: Box::new(move |message| secret.sign(message).to_bytes().to_vec()),
                    verify: Box::new(move |message, signature| {
                        let signature = Ed25519Signature::from_bytes(signature.try_into().expect("64 bytes"));
                        public.verify(message, &signature).expect("a valid signature");
                    }),
                }
            }
            Algorithm::Es256 => {
                let secret = EcdsaP256SecretKey::from_bytes([1; 32]).expect("a P-256 scalar");
                let public = secret.public_key();
                let point = public.to_sec1_bytes();
                let coordinate = move |at: usize| point[at..at + 32].try_into().expect("a coordinate");
                let (x, y): ([u8; 32], [u8; 32]) = (coordinate(1), coordinate(33));
                let (first, second) = (base64url(&x), base64url(&y));
                Self {
                    key: Box::new(move || trusted(PublicKey::P256 { x: &x, y: &y })),
                    public: Vec::new(),
                    jwk: format!(r#"{{"kty":"EC","crv":"P-256","kid":"k1","x":"{first}","y":"{second}"}}"#),
                    sign: Box::new(move |message| secret.try_sign(message).expect("a signature").to_bytes().to_vec()),
                    verify: Box::new(move |message, signature| {
                        let signature = signature.try_into().expect("64 bytes");
                        let signature = EcdsaP256Signature::from_bytes(signature).expect("two scalars");
                        public.verify(message, &signature).expect("a valid signature");
                    }),
                }
            }
            Algorithm::MlDsa65 => {
                let (public, secret) = MlDsa65::keypair_from_seed(&[1; 32]).expect("a key pair");
                let encoded = public.to_bytes();
                Self {
                    key: Box::new(move || trusted(PublicKey::MlDsa65(&encoded))),
                    public: Vec::new(),
                    jwk: String::new(),
                    sign: Box::new(move |message| {
                        let signature = secret.sign_deterministic(message, &[]);
                        signature.expect("a signature").as_bytes().to_vec()
                    }),
                    verify: Box::new(move |message, signature| {
                        let signature = MlDsa65Signature::try_from_slice(signature).expect("a signature");
                        public.verify(message, &signature).expect("a valid signature");
                    }),
                }
            }
            Algorithm::MlDsa65EcdsaP256 => {
                let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
                    let _: () = out.fill(1);
                    Ok(())
                })
                .expect("a key pair");
                let encoded = public.to_bytes();
                Self {
                    key: Box::new(move || trusted(PublicKey::MlDsa65EcdsaP256(&encoded))),
                    public: encoded.to_vec(),
                    jwk: String::new(),
                    sign: Box::new(move |message| {
                        let signature = secret.sign_deterministic(message, &[]);
                        signature.expect("a signature").as_bytes().to_vec()
                    }),
                    verify: Box::new(move |message, signature| {
                        let signature = MlDsa65EcdsaP256Signature::try_from_slice(signature).expect("a signature");
                        public.verify(message, &signature).expect("a valid signature");
                    }),
                }
            }
            // RS256 with the 2,048-bit key of RFC 7515, appendix A.2.
            _ => {
                let part = |name| jwk::member(jwk::RS256_PRIVATE, name);
                let parts = RsaPrivateKeyParts {
                    modulus: &part("n"),
                    public_exponent: 65_537,
                    private_exponent: &part("d"),
                    prime_p: &part("p"),
                    prime_q: &part("q"),
                    exponent_p: &part("dp"),
                    exponent_q: &part("dq"),
                    coefficient: &part("qi"),
                };
                let policy = RsaPublicKeyPolicy::MODULUS_2048_TO_8192;
                let secret = RsaPrivateKey::from_components_with_policy(parts, &policy).expect("the RSA key");
                let public = secret.public_key().clone();
                let (n, e) = (part("n"), part("e"));
                Self {
                    key: Box::new(move || trusted(PublicKey::Rsa { n: &n, e: &e })),
                    public: Vec::new(),
                    jwk: jwk::RS256_KEY.replacen('{', r#"{"kid":"k1","#, 1),
                    sign: Box::new(move |message| {
                        let mut signature = vec![0; 256];
                        let signed = secret.sign_pkcs1v15(RsaPkcs1v15Profile::Sha256, message, &mut signature);
                        signed.expect("a signature");
                        signature
                    }),
                    verify: Box::new(move |message, signature| {
                        let verified = public.verify_pkcs1v15(RsaPkcs1v15Profile::Sha256, message, signature);
                        verified.expect("a valid signature");
                    }),
                }
            }
        }
    }
}
