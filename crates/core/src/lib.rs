#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod checked_source;
#[cfg(target_os = "linux")]
pub mod confined_linux;
#[cfg(target_os = "macos")]
pub mod confined_macos;
#[cfg(windows)]
pub mod confined_windows;
#[cfg(target_os = "linux")]
pub mod destination_linux;
#[cfg(target_os = "macos")]
pub mod destination_macos;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod destination_namespace;
#[cfg(windows)]
pub mod destination_windows;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod directory;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod directory_reconciliation;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod interrupted_report;
pub mod journal;
#[cfg(target_os = "linux")]
pub mod linux_identity_probe;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod local_copy;
pub mod local_discovery;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod local_manifest;
pub mod manifest;
pub mod name_policy;
pub mod planner;
#[cfg(any(target_os = "macos", windows))]
pub mod private_staging;
pub mod provider;
pub mod provider_io;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod published;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod receipt_reconciliation;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod recovery_assessment;
pub mod recovery_evidence;
pub mod recovery_policy;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod recovery_review;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod recovery_roots;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod recursive_copy;
pub mod relative_path;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod root_identity;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod source_reconciliation;
#[cfg(any(target_os = "macos", windows))]
pub mod staging_recovery;
pub mod transfer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    Pending,
    Transferring,
    LocalVerified,
    AwaitingRemoteConfirmation,
    Confirmed,
    Failed,
}

impl TransferState {
    pub fn remote_confirmed(self) -> bool {
        self == Self::Confirmed
    }
}

/// Conservative portable segment validation, not filesystem confinement.
pub fn portable_segment(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(*prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_verification_is_not_remote_confirmation() {
        assert!(!TransferState::LocalVerified.remote_confirmed());
        assert!(!TransferState::AwaitingRemoteConfirmation.remote_confirmed());
        assert!(TransferState::Confirmed.remote_confirmed());
    }

    #[test]
    fn rejects_nonportable_names() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "NUL.txt",
            "COM1",
            "LPT².log",
            "x.",
            "x ",
        ] {
            assert!(!portable_segment(name));
        }
        assert!(portable_segment("résumé.pdf"));
    }
}
