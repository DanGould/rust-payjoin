### Breaking Changes

- Every method that takes a fee rate now takes a `FeeRate`, built with
  `FeeRate.from_sat_per_vb` or `FeeRate.from_sat_per_kwu`. The methods used
  to take plain integers in different units: `apply_fee_range` and
  `ReceiverBuilder.with_max_fee_rate` in sat/vB,
  `check_broadcast_suitability`, `apply_broadcast_suitability` and the
  `SenderBuilder` `build_*` methods in sat/kwu. Build from sat/kwu to
  express a rate below 1 sat/vB.
- `check_broadcast_suitability`, `apply_broadcast_suitability`,
  `apply_fee_range` and `ReceiverBuilder.with_max_fee_rate` no longer fail:
  the `FeeRate` constructors reject an out-of-range rate with
  `FfiValidationError.FeeRateOutOfRange` instead. `FeeRateError` is removed.
