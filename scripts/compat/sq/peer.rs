use pgp::{
    cert::prelude::*,
    crypto::{KeyPair, SessionKey},
    packet::{PKESK, SKESK},
    parse::{stream::*, Parse},
    policy::StandardPolicy,
    serialize::{stream::*, Serialize},
    types::SymmetricAlgorithm,
    KeyHandle, Profile, Result,
};
use sequoia_openpgp as pgp;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
};
const TEXT: &[u8] = b"OpenPGP exchange\n";

struct Receive(KeyPair);
impl VerificationHelper for Receive {
    fn get_certs(&mut self, _: &[KeyHandle]) -> Result<Vec<Cert>> {
        Ok(vec![])
    }
    fn check(&mut self, layers: MessageStructure) -> Result<()> {
        for layer in layers {
            assert!(!matches!(layer, MessageLayer::SignatureGroup { .. }));
        }
        Ok(())
    }
}
impl DecryptionHelper for Receive {
    fn decrypt(
        &mut self,
        keys: &[PKESK],
        _: &[SKESK],
        cipher: Option<SymmetricAlgorithm>,
        accept: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> Result<Option<Cert>> {
        assert_eq!(keys.len(), 1);
        let (algo, session) = keys[0].decrypt(&mut self.0, cipher).expect("recipient key");
        assert!(accept(algo, &session));
        Ok(None)
    }
}

fn main() -> Result<()> {
    let (suite, profile) = match std::env::args().nth(1).as_deref() {
        Some("gnupg") => (CipherSuite::Cv25519, Profile::RFC4880),
        Some("legacy-rsa") => (CipherSuite::RSA3k, Profile::RFC4880),
        Some("pqc-hybrid") => (CipherSuite::MLDSA65_Ed25519, Profile::RFC9580),
        Some("pqc-high") => (CipherSuite::MLDSA87_Ed448, Profile::RFC9580),
        _ => panic!("unexpected suite"),
    };
    let policy = &StandardPolicy::new();
    let go = Cert::from_file("go.pub")?;
    let pgp::Packet::Signature(sig) = pgp::Packet::from_file("go.sig")? else {
        panic!("expected signature")
    };
    let valid = || {
        go.keys()
            .with_policy(policy, None)
            .supported()
            .alive()
            .revoked(false)
    };
    assert!(valid()
        .for_signing()
        .any(|k| sig.verify_message(k.key(), TEXT).is_ok()));
    let (own, _) = CertBuilder::new()
        .set_profile(profile)?
        .set_cipher_suite(suite)
        .add_userid("Sequoia <sq@example.test>")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;
    own.serialize(&mut File::create("peer.pub")?)?;
    let keys = || {
        own.keys()
            .unencrypted_secret()
            .with_policy(policy, None)
            .supported()
            .alive()
            .revoked(false)
    };
    let sign = keys()
        .for_signing()
        .next()
        .unwrap()
        .key()
        .clone()
        .into_keypair()?;
    let mut signature = Signer::new(Message::new(File::create("peer.sig")?), sign)?
        .detached()
        .build()?;
    signature.write_all(TEXT)?;
    signature.finalize()?;
    let cipher = Encryptor::for_recipients(
        Message::new(File::create("peer.pgp")?),
        valid().for_transport_encryption(),
    )
    .symmetric_algo(SymmetricAlgorithm::AES256)
    .build()?;
    let mut out = LiteralWriter::new(cipher).build()?;
    out.write_all(TEXT)?;
    out.finalize()?;
    println!("ready");
    io::stdout().flush()?;
    io::copy(&mut io::stdin(), &mut io::sink())?;
    let decrypt = keys()
        .for_transport_encryption()
        .next()
        .unwrap()
        .key()
        .clone()
        .into_keypair()?;
    let mut clear = vec![];
    DecryptorBuilder::from_bytes(&fs::read("go.pgp")?)?
        .with_policy(policy, None, Receive(decrypt))?
        .read_to_end(&mut clear)?;
    assert_eq!(clear, TEXT);
    Ok(())
}
