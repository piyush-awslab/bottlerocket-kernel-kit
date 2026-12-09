#![no_std]

extern crate alloc;

pub mod hob;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadAttempt {
    pub load_status: usize,
    pub handle_present: bool,
    pub unload_status: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyResult {
    Authorized,
    AccessDenied,
    SecurityViolation,
    Invalid,
}

impl LoadAttempt {
    pub fn classify(self) -> PolicyResult {
        let error_bit = 1usize << (usize::BITS - 1);
        match (self.load_status, self.handle_present, self.unload_status) {
            (0, true, Some(0)) => PolicyResult::Authorized,
            (status, false, None) if status == error_bit | 15 => PolicyResult::AccessDenied,
            (status, true, Some(0)) if status == error_bit | 26 => PolicyResult::SecurityViolation,
            _ => PolicyResult::Invalid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_requires_documented_handles_and_successful_cleanup() {
        let error = 1usize << (usize::BITS - 1);
        for (status, handle, unload, expected) in [
            (0, true, Some(0), PolicyResult::Authorized),
            (error | 15, false, None, PolicyResult::AccessDenied),
            (error | 26, true, Some(0), PolicyResult::SecurityViolation),
            (0, false, None, PolicyResult::Invalid),
            (error | 15, true, Some(0), PolicyResult::Invalid),
            (error | 26, false, None, PolicyResult::Invalid),
            (error | 26, true, Some(error | 7), PolicyResult::Invalid),
            (0, true, Some(error | 7), PolicyResult::Invalid),
            (error | 14, false, None, PolicyResult::Invalid),
            (error | 1, false, None, PolicyResult::Invalid),
        ] {
            let attempt = LoadAttempt {
                load_status: status,
                handle_present: handle,
                unload_status: unload,
            };
            assert_eq!(attempt.classify(), expected, "{attempt:?}");
        }
    }
}
