use super::ProfileCheckStatus;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SmState {
    NoData = 1,
    Init,
    Valid,
    Invalid,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmConfig {
    pub window_size_valid: u8,
    pub window_size_init: u8,
    pub window_size_invalid: u8,
    pub min_ok_state_valid: u8,
    pub min_ok_state_init: u8,
    pub min_ok_state_invalid: u8,
    pub max_error_state_valid: u8,
    pub max_error_state_init: u8,
    pub max_error_state_invalid: u8,
    #[serde(default)]
    pub clear_to_invalid: bool,
    #[serde(default)]
    pub transit_to_invalid_extended: bool,
    #[serde(default)]
    pub combined_no_data_init_count: bool,
}
impl SmConfig {
    fn thresholds(&self, state: SmState) -> (u8, u8, u8) {
        match state {
            SmState::Valid | SmState::NoData => (
                self.window_size_valid,
                self.min_ok_state_valid,
                self.max_error_state_valid,
            ),
            SmState::Init => (
                self.window_size_init,
                self.min_ok_state_init,
                self.max_error_state_init,
            ),
            SmState::Invalid => (
                self.window_size_invalid,
                self.min_ok_state_invalid,
                self.max_error_state_invalid,
            ),
        }
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        // PRS_E2E_CONSTR_03176..03181, 06301..06302: thresholds must be attainable.
        if self.min_ok_state_valid == 0
            || self.min_ok_state_valid > self.min_ok_state_init
            || self.min_ok_state_init > self.min_ok_state_invalid
            || self.max_error_state_valid < self.max_error_state_init
            || self.max_error_state_init < self.max_error_state_invalid
            || self.window_size_valid < self.window_size_init
            || self.window_size_valid < self.window_size_invalid
            || [SmState::Init, SmState::Invalid, SmState::Valid]
                .iter()
                .any(|&s| {
                    let (w, m, e) = self.thresholds(s);
                    u16::from(m) + u16::from(e) > u16::from(w)
                })
        {
            return Err("invalid E2E state machine windows or thresholds");
        }
        Ok(())
    }
}
#[derive(Debug)]
pub struct StateMachine {
    cfg: SmConfig,
    state: SmState,
    window: VecDeque<ProfileCheckStatus>,
    cycles: u8,
}
impl StateMachine {
    pub fn new(cfg: SmConfig) -> Result<Self, &'static str> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            state: SmState::NoData,
            window: VecDeque::new(),
            cycles: 0,
        })
    }
    pub fn state(&self) -> SmState {
        self.state
    }
    /// Figures 6.131–6.136. Keeping only the current window discards precisely
    /// the older slots that ClearRemainingStatus clears on later window growth.
    pub fn step(&mut self, status: ProfileCheckStatus) -> SmState {
        use SmState::*;
        let cfg = &self.cfg;
        let (size, min_ok, max_err) = cfg.thresholds(self.state);
        if self.state == NoData {
            self.window.clear();
        }
        if self.window.len() == size as usize {
            self.window.pop_front();
        }
        self.window.push_back(status);
        if cfg.transit_to_invalid_extended && matches!(self.state, NoData | Init) {
            self.cycles = self.cycles.saturating_add(1);
        }
        // PRS_E2E_00920: lost-but-accepted counts as OK; sequence failures are neither OK nor ERROR.
        let ok = self.window.iter().filter(|s| s.accepted()).count() as u8;
        let errors = self
            .window
            .iter()
            .filter(|&&s| s == ProfileCheckStatus::Error)
            .count() as u8;
        let enough = ok >= min_ok && errors <= max_err;
        let next = match self.state {
            NoData if cfg.transit_to_invalid_extended && self.cycles >= cfg.window_size_init => {
                Invalid
            }
            NoData
                if !matches!(
                    status,
                    ProfileCheckStatus::Error | ProfileCheckStatus::NoNewData
                ) =>
            {
                Init
            }
            Init | Invalid if enough => Valid,
            Init if errors > max_err
                || (cfg.transit_to_invalid_extended
                    && size.saturating_sub(self.cycles).saturating_add(ok) < min_ok) =>
            {
                Invalid
            }
            Valid if !enough => Invalid,
            state => state,
        };
        if (next == Init && self.state == NoData)
            || (next == Invalid
                && ((self.state != Invalid && cfg.clear_to_invalid)
                    || (self.state == Invalid && status == ProfileCheckStatus::Error)))
        {
            self.window.clear();
            if !cfg.combined_no_data_init_count {
                self.cycles = 0;
            }
        }
        let limit = cfg.thresholds(next).0 as usize;
        while self.window.len() > limit {
            self.window.pop_front();
        }
        self.state = next;
        next
    }
}
