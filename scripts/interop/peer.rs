use pgp::{
    composed::{
        Deserializable, DetachedSignature, EncryptionCaps, KeyType, Message, MessageBuilder,
        SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder,
    },
    crypto::{
        aead::{AeadAlgorithm, ChunkSize},
        hash::HashAlgorithm,
        public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    ser::Serialize,
    types::{KeyDetails, KeyVersion, Password},
};
use std::{
    fs,
    io::{self, Write},
};
const TEXT: &[u8] = b"RFC 9980 exchange\n";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (sign, enc, verify, recipient) = match std::env::args().nth(1).as_deref() {
        Some("pqc-hybrid") => (
            KeyType::MlDsa65Ed25519,
            KeyType::MlKem768X25519,
            PublicKeyAlgorithm::MlDsa65Ed25519,
            PublicKeyAlgorithm::MlKem768X25519,
        ),
        Some("pqc-high") => (
            KeyType::MlDsa87Ed448,
            KeyType::MlKem1024X448,
            PublicKeyAlgorithm::MlDsa87Ed448,
            PublicKeyAlgorithm::MlKem1024X448,
        ),
        _ => panic!("unknown profile"),
    };
    let mut rng = rand::thread_rng();
    let aes = SymmetricKeyAlgorithm::AES256;
    let mode = AeadAlgorithm::Ocb;
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(sign)
        .can_sign(true)
        .primary_user_id("Rust <rust@example.test>".into())
        .feature_seipd_v2(true)
        .preferred_symmetric_algorithms(vec![aes].into())
        .preferred_aead_algorithms(vec![(aes, mode)].into())
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(enc)
                .can_encrypt(EncryptionCaps::All)
                .build()?,
        )
        .build()?
        .generate(&mut rng)?;
    let public = SignedPublicKey::from_bytes(&fs::read("go.pub")?[..])?;
    public.verify_bindings()?;
    assert_eq!(public.primary_key.algorithm(), verify);
    let find = |algo| {
        public
            .public_subkeys
            .iter()
            .find(|k| k.algorithm() == algo)
            .unwrap()
    };
    let sig = DetachedSignature::from_bytes(&fs::read("go.sig")?[..])?;
    sig.verify(find(verify), TEXT)?;
    let mut builder =
        MessageBuilder::from_bytes("", TEXT).seipd_v2(&mut rng, aes, mode, ChunkSize::default());
    builder.encrypt_to_key(&mut rng, find(recipient))?;
    fs::write("rust.pgp", builder.to_vec(&mut rng)?)?;
    fs::write("rust.pub", key.to_public_key().to_bytes()?)?;
    let sig = DetachedSignature::sign_binary_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha512,
        TEXT,
    )?;
    fs::write("rust.sig", sig.to_bytes()?)?;
    println!("ready");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let encrypted = fs::read("go.pgp")?;
    let mut clear = Message::from_bytes(&encrypted[..])?.decrypt(&Password::empty(), &key)?;
    assert_eq!(clear.as_data_string()?.as_bytes(), TEXT);
    Ok(())
}
