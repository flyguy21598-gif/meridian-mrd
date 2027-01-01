# Protocol 07: Cryptography, Key Hygiene, and Payment Encoding

## Mandatory Constraints
- Secret keys (including ML-DSA-65 post-quantum keys) must be zeroized on drop; admin token comparisons must be constant-time.
- Transaction signing domains must remain isolated per network preset (`public_testnet` vs `private_testnet` vs `mainnet`).
- Payment URIs and ISO/IEC 18004 QR codes must use exact integer decimal formatting (zero `f64` rounding) and RFC 3986 percent-encoding, verified by an independent QR decoder (`rsvg-convert` + `zbarimg`).

## Acceptance Criteria
- `finding2_public_and_private_testnets_have_isolated_tx_chain_ids` passes.
- `merchant_invoice_roundtrips_exact_amounts_and_special_char_memos` passes including `> 2^53` arcs, `u64::MAX`, UTF-8/special-char memos, and independent `zbarimg` decoding when installed.
