//! Benchmarks FN-DSA-512 against Ed25519. Run with `cargo bench -p milon_crypto --bench fn_dsa512`.

use criterion::{Criterion, criterion_group, criterion_main};
use milon_crypto::{
    PublicKey,
    secretkey::SecretKey,
    signature::{Signature, verify_batch},
};
use std::hint::black_box;

const TX_HASH: [u8; 32] = [0xAB; 32];

fn bench_fn_dsa512(c: &mut Criterion) {
    let sk = SecretKey::new_fn_dsa512();
    let pk = sk.fn_dsa512_public().unwrap();
    let msg = black_box(&TX_HASH[..]);

    c.bench_function("fn_dsa512_keygen", |b| {
        b.iter(SecretKey::new_fn_dsa512);
    });

    c.bench_function("fn_dsa512_sign", |b| {
        b.iter(|| sk.sign_fn_dsa512(msg).unwrap());
    });

    let signer = sk.fn_dsa512_signer().unwrap();
    c.bench_function("fn_dsa512_sign_cached", |b| {
        b.iter(|| signer.sign(msg).unwrap());
    });

    let sig = sk.sign_fn_dsa512(msg).unwrap();
    c.bench_function("fn_dsa512_verify", |b| {
        b.iter(|| sig.verify(msg, &pk).unwrap());
    });

    let Signature::FNDSA512(sig) = &sig else {
        unreachable!("FN-DSA signing produces an FN-DSA signature");
    };
    let verifier = pk.fn_dsa512_verifier().unwrap();
    c.bench_function("fn_dsa512_verify_cached", |b| {
        b.iter(|| verifier.verify(sig, msg).unwrap());
    });

    let batch_n = 8usize;
    let mut batch_sigs = Vec::with_capacity(batch_n);
    let mut batch_pks = Vec::with_capacity(batch_n);
    let mut batch_msgs = Vec::with_capacity(batch_n);
    for _ in 0..batch_n {
        let sk_i = SecretKey::new_fn_dsa512();
        batch_pks.push(sk_i.fn_dsa512_public().unwrap());
        batch_sigs.push(sk_i.sign_fn_dsa512(msg).unwrap());
        batch_msgs.push(msg);
    }
    let batch_sig_refs: Vec<&Signature> = batch_sigs.iter().collect();
    c.bench_function("fn_dsa512_verify_batch_8", |b| {
        b.iter(|| verify_batch(&batch_sig_refs, &batch_msgs, &batch_pks).unwrap());
    });
}

fn bench_ed25519_compare(c: &mut Criterion) {
    let sk = SecretKey::new_pure();
    let pk: PublicKey = sk.ed25519_public();
    let msg = black_box(&TX_HASH[..]);

    c.bench_function("ed25519_sign", |b| {
        b.iter(|| sk.sign_ed25519(msg));
    });

    let sig = sk.sign_ed25519(msg);
    c.bench_function("ed25519_verify", |b| {
        b.iter(|| sig.verify(msg, &pk).unwrap());
    });
}

criterion_group!(benches, bench_fn_dsa512, bench_ed25519_compare);
criterion_main!(benches);
