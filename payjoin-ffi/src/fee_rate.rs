use crate::error::FfiValidationError;
use crate::validation::{validate_fee_rate_sat_per_kwu, validate_fee_rate_sat_per_vb};

/// A fee rate, built from whichever unit the caller has.
///
/// Every method that takes a fee rate takes this type, so the caller states
/// the unit once, at construction. 1 sat/vB is 250 sat/kwu; build from
/// sat/kwu to express a rate below 1 sat/vB.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Object)]
#[uniffi::export(Debug, Eq)]
pub struct FeeRate(payjoin::bitcoin::FeeRate);

#[uniffi::export]
impl FeeRate {
    /// A fee rate in satoshis per virtual byte.
    ///
    /// Fails if a maximum-weight block at this rate would overflow an amount.
    #[uniffi::constructor]
    pub fn from_sat_per_vb(sat_per_vb: u64) -> Result<Self, FfiValidationError> {
        validate_fee_rate_sat_per_vb(sat_per_vb).map(Self)
    }

    /// A fee rate in satoshis per 1000 weight units.
    ///
    /// Fails if a maximum-weight block at this rate would overflow an amount.
    #[uniffi::constructor]
    pub fn from_sat_per_kwu(sat_per_kwu: u64) -> Result<Self, FfiValidationError> {
        validate_fee_rate_sat_per_kwu(sat_per_kwu).map(Self)
    }

    /// The fee rate in satoshis per 1000 weight units.
    pub fn to_sat_per_kwu(&self) -> u64 { self.0.to_sat_per_kwu() }

    /// The fee rate in satoshis per virtual byte, rounded up.
    pub fn to_sat_per_vb_ceil(&self) -> u64 { self.0.to_sat_per_vb_ceil() }
}

impl From<&FeeRate> for payjoin::bitcoin::FeeRate {
    fn from(value: &FeeRate) -> Self { value.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_agree() {
        let per_vb = FeeRate::from_sat_per_vb(2).expect("in range");
        let per_kwu = FeeRate::from_sat_per_kwu(500).expect("in range");
        assert_eq!(per_vb, per_kwu);
        assert_eq!(per_vb.to_sat_per_kwu(), 500);
        assert_eq!(per_kwu.to_sat_per_vb_ceil(), 2);
    }

    #[test]
    fn sub_sat_per_vb_rate_is_expressible() {
        let rate = FeeRate::from_sat_per_kwu(25).expect("in range");
        assert_eq!(rate.to_sat_per_kwu(), 25);
        assert_eq!(rate.to_sat_per_vb_ceil(), 1);
    }

    #[test]
    fn out_of_range_rates_are_rejected() {
        assert!(matches!(
            FeeRate::from_sat_per_vb(u64::MAX),
            Err(FfiValidationError::FeeRateOutOfRange { .. })
        ));
        assert!(matches!(
            FeeRate::from_sat_per_kwu(u64::MAX),
            Err(FfiValidationError::FeeRateOutOfRange { .. })
        ));
    }
}
