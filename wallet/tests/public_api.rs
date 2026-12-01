use milon_wallet::{
    DerivationPath, Mnemonic, Wallet, derive_classical_sk, derive_fn_dsa512_sk,
    derive_keyless_address, keyless,
};
use zeroize::Zeroizing;

#[test]
fn keyless_exports_match_the_protocol_address() {
    let provider = [1; 32];
    let address = derive_keyless_address(&provider, "client-a", "alice");
    assert_eq!(address.to_hex(), "60adfcb0a3df9632b5ac6d5ace6fd5ef25cd1e19");
    assert_eq!(
        address,
        keyless::derive_keyless_address(&provider, "client-a", "alice")
    );
}

#[test]
fn recover_default_accounts_from_a_shared_seed() {
    let mnemonic = Mnemonic::from_phrase(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .unwrap();
    let passphrase = "TREZOR";
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));

    let classical_path = DerivationPath::parse("m/44'/1111'/7'/0'").unwrap();
    let classical = derive_classical_sk(&seed, &classical_path).unwrap();
    let recovered = Wallet::derive_classical_default_account(&mnemonic, passphrase, 7).unwrap();
    assert_eq!(classical.ed25519_public(), recovered.ed25519_public());

    let pq_path = DerivationPath::parse("m/44'/1111'/7'/1'").unwrap();
    let pq = derive_fn_dsa512_sk(&seed, &pq_path).unwrap();
    let recovered = Wallet::derive_fn_dsa512_default_account(&mnemonic, passphrase, 7).unwrap();
    assert_eq!(
        pq.fn_dsa512_public().unwrap(),
        recovered.fn_dsa512_public().unwrap()
    );
}
