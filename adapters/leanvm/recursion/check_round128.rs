use experimental_pcs::{LOG_PACKING, whir_config::WhirSecurityConfig};
fn main() {
    assert_eq!(verifier::SECURITY_BITS, 128);
    let mut checked = 0;
    for log_n in verifier::MIN_STACKED_LOG..=verifier::MAX_STACKED_LOG {
        for rate in verifier::MIN_LOG_INV_RATE..=verifier::MAX_LOG_INV_RATE {
            let cfg =
                WhirSecurityConfig::derive_config_with_log_inv_rate(log_n + LOG_PACKING, rate)
                    .unwrap()
                    .to_config()
                    .unwrap();
            let verifier = verifier::derive_config(log_n, rate).unwrap();
            assert_eq!(cfg.queries, verifier.queries);
            assert_eq!(cfg.log_inv_rates, verifier.log_inv_rates);
            assert_eq!(cfg.level_shapes(log_n).ks, verifier.folds);
            checked += 1;
        }
    }
    let terminal = WhirSecurityConfig::compact_terminal().unwrap();
    println!(
        "round_bits={} checked={} terminal={:?}",
        verifier::SECURITY_BITS,
        checked,
        terminal.queries
    );
}
