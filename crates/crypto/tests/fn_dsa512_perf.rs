//! Reports FN-DSA-512 timings. Run with `cargo test -p milon_crypto fn_dsa512_perf_report -- --nocapture`.

use milon_crypto::{
    secretkey::SecretKey,
    signature::{Signature, verify_batch},
};
use std::time::Instant;

const TX_HASH: [u8; 32] = [0xCD; 32];

fn report_line(operation: &str, curve: &str, iterations: u32, elapsed: std::time::Duration) {
    let total_ms = elapsed.as_secs_f64() * 1000.0;
    let us_per_op = elapsed.as_micros() as f64 / f64::from(iterations);
    eprintln!(
        "| {operation:<16} | {curve:<10} | {iterations:>10} | {total_ms:>8.3} | {us_per_op:>9.1} |",
    );
}

#[test]
fn fn_dsa512_perf_report() {
    eprintln!();
    eprintln!("| operation        | curve      | iterations | total_ms | us_per_op |");
    eprintln!("|------------------|------------|------------|----------|-----------|");

    let keygen_iters = 10u32;
    let t0 = Instant::now();
    for _ in 0..keygen_iters {
        std::hint::black_box(SecretKey::new_fn_dsa512());
    }
    report_line("keygen", "FN-DSA512", keygen_iters, t0.elapsed());

    let sk = SecretKey::new_fn_dsa512();
    let pk = sk.fn_dsa512_public().unwrap();
    let msg = &TX_HASH[..];

    let sign_iters = 50u32;
    let t1 = Instant::now();
    for _ in 0..sign_iters {
        std::hint::black_box(sk.sign_fn_dsa512(msg).unwrap());
    }
    report_line("sign", "FN-DSA512", sign_iters, t1.elapsed());

    let sig = sk.sign_fn_dsa512(msg).unwrap();
    let verify_iters = 50u32;
    let t2 = Instant::now();
    for _ in 0..verify_iters {
        std::hint::black_box(sig.verify(msg, &pk)).unwrap();
    }
    report_line("verify", "FN-DSA512", verify_iters, t2.elapsed());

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

    let batch_iters = 50u32;
    let t3 = Instant::now();
    for _ in 0..batch_iters {
        std::hint::black_box(verify_batch(&batch_sig_refs, &batch_msgs, &batch_pks)).unwrap();
    }
    report_line("verify_batch_x8", "FN-DSA512", batch_iters, t3.elapsed());

    let ed_sk = SecretKey::new_pure();
    let ed_pk = ed_sk.ed25519_public();
    let t4 = Instant::now();
    for _ in 0..sign_iters {
        std::hint::black_box(ed_sk.sign_ed25519(msg));
    }
    report_line("sign", "Ed25519", sign_iters, t4.elapsed());

    let ed_sig = ed_sk.sign_ed25519(msg);
    let t5 = Instant::now();
    for _ in 0..verify_iters {
        std::hint::black_box(ed_sig.verify(msg, &ed_pk)).unwrap();
    }
    report_line("verify", "Ed25519", verify_iters, t5.elapsed());
    eprintln!();
}
