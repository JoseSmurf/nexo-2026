//! Validated core input types. This module is the fence: fields are
//! private here, so neither external embedders nor sibling modules in
//! this crate can construct or mutate a value that skipped validation.

use serde::{Deserialize, Serialize};

/// A validated transaction intent: fields are private so the only ways
/// in are [`TransactionIntent::new`] (full validation, including the
/// anti-replay freshness window against server time) and deserialization
/// (intrinsic validation: non-empty user, non-zero amount, risk below
/// 100%). Freshness cannot be checked at parse time because it needs a
/// trusted server clock; callers that parse untrusted input must still
/// construct through `new` before evaluating. Direct construction and
/// field mutation do not compile:
///
/// ```compile_fail
/// let tx = syntax_engine::TransactionIntent {
///     user_id: "", amount_cents: 0, is_pep: false, has_active_kyc: false,
///     timestamp_utc_ms: 0, risk_bps: 65_535, ui_hash_valid: true,
/// };
/// ```
#[derive(Debug, Clone, Copy, Serialize)]
pub struct TransactionIntent<'a> {
    user_id: &'a str,
    amount_cents: u64,
    is_pep: bool,
    has_active_kyc: bool,
    timestamp_utc_ms: u64,
    risk_bps: u16,
    ui_hash_valid: bool,
}

impl<'de> Deserialize<'de> for TransactionIntent<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire<'a> {
            #[serde(borrow)]
            user_id: &'a str,
            amount_cents: u64,
            is_pep: bool,
            has_active_kyc: bool,
            timestamp_utc_ms: u64,
            risk_bps: u16,
            ui_hash_valid: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::from_intrinsic(
            wire.user_id,
            wire.amount_cents,
            wire.is_pep,
            wire.has_active_kyc,
            wire.timestamp_utc_ms,
            wire.risk_bps,
            wire.ui_hash_valid,
        )
        .map_err(serde::de::Error::custom)
    }
}

/// Engine policy with private fields: the only ways in are
/// [`EngineConfig::default`] and the validated [`EngineConfig::new`],
/// so an out-of-range timezone, a night hour past 23, a zero limit or
/// an AML risk threshold above 100% cannot reach the engine.
#[derive(Debug, Clone, Copy)]
pub struct EngineConfig {
    tz_offset_minutes: i16,
    night_start: u8,
    night_end: u8,
    night_limit_cents: u64,
    aml_amount_cents: u64,
    aml_risk_bps: u16,
}

impl EngineConfig {
    /// Real UTC offsets run from -12:00 to +14:00.
    pub const MIN_TZ_OFFSET_MINUTES: i16 = -720;
    pub const MAX_TZ_OFFSET_MINUTES: i16 = 840;

    pub fn new(
        tz_offset_minutes: i16,
        night_start: u8,
        night_end: u8,
        night_limit_cents: u64,
        aml_amount_cents: u64,
        aml_risk_bps: u16,
    ) -> Result<Self, &'static str> {
        if !(Self::MIN_TZ_OFFSET_MINUTES..=Self::MAX_TZ_OFFSET_MINUTES).contains(&tz_offset_minutes)
        {
            return Err("REJECTED: tz_offset_minutes out of range");
        }
        if night_start > 23 || night_end > 23 {
            return Err("REJECTED: night hour out of range");
        }
        if night_limit_cents == 0 {
            return Err("REJECTED: zero night limit");
        }
        if aml_amount_cents == 0 {
            return Err("REJECTED: zero AML amount threshold");
        }
        if aml_risk_bps > 10_000 {
            return Err("REJECTED: AML risk threshold above 100%");
        }
        Ok(Self {
            tz_offset_minutes,
            night_start,
            night_end,
            night_limit_cents,
            aml_amount_cents,
            aml_risk_bps,
        })
    }

    pub fn tz_offset_minutes(&self) -> i16 {
        self.tz_offset_minutes
    }
    pub fn night_start(&self) -> u8 {
        self.night_start
    }
    pub fn night_end(&self) -> u8 {
        self.night_end
    }
    pub fn night_limit_cents(&self) -> u64 {
        self.night_limit_cents
    }
    pub fn aml_amount_cents(&self) -> u64 {
        self.aml_amount_cents
    }
    pub fn aml_risk_bps(&self) -> u16 {
        self.aml_risk_bps
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            tz_offset_minutes: -180,
            night_start: 20,
            night_end: 6,
            night_limit_cents: 100_000,
            aml_amount_cents: 5_000_000,
            aml_risk_bps: 9_000,
        }
    }
}

impl<'a> TransactionIntent<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        user_id: &'a str,
        amount_cents: u64,
        is_pep: bool,
        has_active_kyc: bool,
        timestamp_utc_ms: u64,
        server_time_ms: u64,
        risk_bps: u16,
        ui_hash_valid: bool,
    ) -> Result<Self, &'static str> {
        let intent = Self::from_intrinsic(
            user_id,
            amount_cents,
            is_pep,
            has_active_kyc,
            timestamp_utc_ms,
            risk_bps,
            ui_hash_valid,
        )?;

        let max_drift_ms = 5 * 60 * 1000;

        if timestamp_utc_ms > server_time_ms.saturating_add(max_drift_ms) {
            return Err("REJECTED: future timestamp");
        }
        if timestamp_utc_ms < server_time_ms.saturating_sub(max_drift_ms) {
            return Err("REJECTED: replay detected");
        }

        Ok(intent)
    }

    #[allow(clippy::too_many_arguments)]
    fn from_intrinsic(
        user_id: &'a str,
        amount_cents: u64,
        is_pep: bool,
        has_active_kyc: bool,
        timestamp_utc_ms: u64,
        risk_bps: u16,
        ui_hash_valid: bool,
    ) -> Result<Self, &'static str> {
        if user_id.trim().is_empty() {
            return Err("REJECTED: empty user_id");
        }
        if amount_cents == 0 {
            return Err("REJECTED: zero amount");
        }
        if risk_bps >= 10_000 {
            return Err("REJECTED: risk >= 100%");
        }
        Ok(Self {
            user_id,
            amount_cents,
            is_pep,
            has_active_kyc,
            timestamp_utc_ms,
            risk_bps,
            ui_hash_valid,
        })
    }

    pub fn user_id(&self) -> &'a str {
        self.user_id
    }
    pub fn amount_cents(&self) -> u64 {
        self.amount_cents
    }
    pub fn is_pep(&self) -> bool {
        self.is_pep
    }
    pub fn has_active_kyc(&self) -> bool {
        self.has_active_kyc
    }
    pub fn timestamp_utc_ms(&self) -> u64 {
        self.timestamp_utc_ms
    }
    pub fn risk_bps(&self) -> u16 {
        self.risk_bps
    }
    pub fn ui_hash_valid(&self) -> bool {
        self.ui_hash_valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_config_new_rejects_out_of_range_policy() {
        // Each invalid dimension is refused by name; boundaries pass.
        assert!(EngineConfig::new(-721, 20, 6, 100_000, 5_000_000, 9_000).is_err());
        assert!(EngineConfig::new(841, 20, 6, 100_000, 5_000_000, 9_000).is_err());
        assert!(EngineConfig::new(-180, 24, 6, 100_000, 5_000_000, 9_000).is_err());
        assert!(EngineConfig::new(-180, 20, 24, 100_000, 5_000_000, 9_000).is_err());
        assert!(EngineConfig::new(-180, 20, 6, 0, 5_000_000, 9_000).is_err());
        assert!(EngineConfig::new(-180, 20, 6, 100_000, 0, 9_000).is_err());
        assert!(EngineConfig::new(-180, 20, 6, 100_000, 5_000_000, 10_001).is_err());
        assert!(EngineConfig::new(-720, 0, 23, 1, 1, 10_000).is_ok());
        assert!(EngineConfig::new(840, 23, 0, 1, 1, 0).is_ok());
    }

    #[test]
    fn transaction_intent_deserialize_rejects_intrinsically_invalid() {
        // Deserialization is not a bypass: empty user, zero amount and
        // risk at/above 100% are refused at parse time.
        for json in [
            r#"{"user_id":"","amount_cents":50000,"is_pep":false,"has_active_kyc":true,"timestamp_utc_ms":1736986840000,"risk_bps":1000,"ui_hash_valid":true}"#,
            r#"{"user_id":"u","amount_cents":0,"is_pep":false,"has_active_kyc":true,"timestamp_utc_ms":1736986840000,"risk_bps":1000,"ui_hash_valid":true}"#,
            r#"{"user_id":"u","amount_cents":50000,"is_pep":false,"has_active_kyc":true,"timestamp_utc_ms":1736986840000,"risk_bps":10000,"ui_hash_valid":true}"#,
        ] {
            assert!(
                serde_json::from_str::<TransactionIntent>(json).is_err(),
                "must reject: {json}"
            );
        }
        let ok = serde_json::from_str::<TransactionIntent>(
            r#"{"user_id":"u","amount_cents":50000,"is_pep":false,"has_active_kyc":true,"timestamp_utc_ms":1736986840000,"risk_bps":9999,"ui_hash_valid":true}"#,
        )
        .expect("valid intent parses");
        assert_eq!(ok.user_id(), "u");
        assert_eq!(ok.amount_cents(), 50_000);
        assert_eq!(ok.risk_bps(), 9_999);
    }
}
