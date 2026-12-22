//! Fail-closed policy boundary for recovery mutations.
//!
//! This version has no validated recovery authority. The policy is separate
//! from all advisory filesystem observations and never accepts them as proof.

use std::convert::Infallible;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryIntent {
    ResumeJob,
    RetryInterruptedEntry,
    AdoptPublishedEntry,
    RemoveNamedStage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPlatform {
    Linux,
    MacOs,
    Windows,
    Unsupported,
}

impl RecoveryPlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unsupported
        }
    }
}

/// Future validated capabilities, not facts inferred from an advisory report.
/// A prerequisite can have useful partial evidence today without being met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPrerequisite {
    TrustedJobProvenance,
    FreshRootAuthorization,
    DurableVolumeAndRootIdentity,
    ExclusiveJobOwnership,
    ConfinedActionScope,
    FreshActionBoundEvidence,
    CrashSafeStateTransition,
    ExplicitActionConsent,
    LinuxRootRegrantAndMountContinuity,
    MacOsSecurityScopedReauthorization,
    WindowsRootReauthorization,
    NamedStageSessionContinuity,
    WindowsNamespaceDurability,
    DurableSourceRevisions,
    HistoricalDirectoryIdentity,
    ResolvedPrefixAndReceiptContinuity,
    PendingEntryPreconditions,
    ResolvedInterruptedOutcome,
    ExclusiveDestinationCreation,
    AuthoritativePublicationProvenance,
    ContentAndReceiptReconciliation,
    ExactOwnedStageAssociation,
    StageNoLongerNeeded,
    HandleBoundRemoval,
}

use RecoveryPrerequisite as Need;

const COMMON: &[Need] = &[
    Need::TrustedJobProvenance,
    Need::FreshRootAuthorization,
    Need::DurableVolumeAndRootIdentity,
    Need::ExclusiveJobOwnership,
    Need::ConfinedActionScope,
    Need::FreshActionBoundEvidence,
    Need::CrashSafeStateTransition,
    Need::ExplicitActionConsent,
];

const LINUX: &[Need] = &[Need::LinuxRootRegrantAndMountContinuity];
const MACOS: &[Need] = &[
    Need::MacOsSecurityScopedReauthorization,
    Need::NamedStageSessionContinuity,
];
const WINDOWS: &[Need] = &[
    Need::WindowsRootReauthorization,
    Need::NamedStageSessionContinuity,
    Need::WindowsNamespaceDurability,
];

const RESUME: &[Need] = &[
    Need::DurableSourceRevisions,
    Need::HistoricalDirectoryIdentity,
    Need::ResolvedPrefixAndReceiptContinuity,
    Need::PendingEntryPreconditions,
    Need::ResolvedInterruptedOutcome,
    Need::ExclusiveDestinationCreation,
];
const RETRY: &[Need] = &[
    Need::DurableSourceRevisions,
    Need::HistoricalDirectoryIdentity,
    Need::ResolvedPrefixAndReceiptContinuity,
    Need::ResolvedInterruptedOutcome,
    Need::ExclusiveDestinationCreation,
];
const ADOPT: &[Need] = &[
    Need::DurableSourceRevisions,
    Need::HistoricalDirectoryIdentity,
    Need::ResolvedPrefixAndReceiptContinuity,
    Need::ResolvedInterruptedOutcome,
    Need::AuthoritativePublicationProvenance,
    Need::ContentAndReceiptReconciliation,
];
const REMOVE: &[Need] = &[
    Need::ResolvedInterruptedOutcome,
    Need::ExactOwnedStageAssociation,
    Need::StageNoLongerNeeded,
    Need::HandleBoundRemoval,
];

/// Diagnostic checklist of capabilities that still lack validated support.
/// All three groups are required together; none can provide authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryRequirements {
    pub common: &'static [RecoveryPrerequisite],
    pub platform: &'static [RecoveryPrerequisite],
    pub action: &'static [RecoveryPrerequisite],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDenialReason {
    /// The current build has no validated recovery implementation.
    RequirementsUnimplemented(RecoveryRequirements),
    /// Linux has unnamed private staging, so named-stage removal is inapplicable.
    NamedStageUnavailable,
    UnsupportedPlatform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryDenial {
    pub intent: RecoveryIntent,
    pub platform: RecoveryPlatform,
    pub reason: RecoveryDenialReason,
}

fn denial_for(platform: RecoveryPlatform, intent: RecoveryIntent) -> RecoveryDenial {
    use RecoveryDenialReason as Reason;
    let platform_requirements = match platform {
        RecoveryPlatform::Linux => LINUX,
        RecoveryPlatform::MacOs => MACOS,
        RecoveryPlatform::Windows => WINDOWS,
        RecoveryPlatform::Unsupported => {
            return RecoveryDenial {
                intent,
                platform,
                reason: Reason::UnsupportedPlatform,
            };
        }
    };
    if platform == RecoveryPlatform::Linux && intent == RecoveryIntent::RemoveNamedStage {
        return RecoveryDenial {
            intent,
            platform,
            reason: Reason::NamedStageUnavailable,
        };
    }
    let action = match intent {
        RecoveryIntent::ResumeJob => RESUME,
        RecoveryIntent::RetryInterruptedEntry => RETRY,
        RecoveryIntent::AdoptPublishedEntry => ADOPT,
        RecoveryIntent::RemoveNamedStage => REMOVE,
    };
    RecoveryDenial {
        platform,
        intent,
        reason: Reason::RequirementsUnimplemented(RecoveryRequirements {
            common: COMMON,
            platform: platform_requirements,
            action,
        }),
    }
}

/// Reject any request for a recovery mutation on the actual build platform.
/// No caller-supplied identity, consent flag, lease, journal or inspection
/// report can bypass this gate. There is deliberately no inhabitable success
/// type, credential format or conversion from advisory observations.
///
/// This does not prevent normal fresh migration or read-only inspections.
/// Do not implement recovery mutations using the diagnostic checklist; a
/// separately reviewed capability-producing policy and native executor are
/// required before any such operation can be supported.
pub fn authorize_recovery(intent: RecoveryIntent) -> Result<Infallible, RecoveryDenial> {
    Err(denial_for(RecoveryPlatform::current(), intent))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTENTS: [RecoveryIntent; 4] = [
        RecoveryIntent::ResumeJob,
        RecoveryIntent::RetryInterruptedEntry,
        RecoveryIntent::AdoptPublishedEntry,
        RecoveryIntent::RemoveNamedStage,
    ];

    #[test]
    fn public_gate_denies_every_intent_for_the_build_platform() {
        for intent in INTENTS {
            let denied = authorize_recovery(intent).unwrap_err();
            assert_eq!(denied.intent, intent);
            assert_eq!(denied.platform, RecoveryPlatform::current());
            assert_eq!(denied, denial_for(RecoveryPlatform::current(), intent));
        }
    }

    #[test]
    fn unsupported_platform_denies_all_operations_without_claiming_support() {
        for intent in INTENTS {
            assert_eq!(
                denial_for(RecoveryPlatform::Unsupported, intent).reason,
                RecoveryDenialReason::UnsupportedPlatform
            );
        }
    }

    fn requirements(platform: RecoveryPlatform, intent: RecoveryIntent) -> RecoveryRequirements {
        let RecoveryDenialReason::RequirementsUnimplemented(requirements) =
            denial_for(platform, intent).reason
        else {
            panic!("expected unmet prerequisites");
        };
        requirements
    }

    #[test]
    fn all_applicable_policies_retain_common_and_native_requirements() {
        for (platform, relevant, named) in [
            (
                RecoveryPlatform::Linux,
                Need::LinuxRootRegrantAndMountContinuity,
                false,
            ),
            (
                RecoveryPlatform::MacOs,
                Need::MacOsSecurityScopedReauthorization,
                true,
            ),
            (
                RecoveryPlatform::Windows,
                Need::WindowsRootReauthorization,
                true,
            ),
        ] {
            for intent in INTENTS {
                if !named && intent == RecoveryIntent::RemoveNamedStage {
                    assert_eq!(
                        denial_for(platform, intent).reason,
                        RecoveryDenialReason::NamedStageUnavailable
                    );
                    continue;
                }
                let required = requirements(platform, intent);
                assert_eq!(required.common, COMMON);
                assert!(required.platform.contains(&relevant));
                assert_eq!(
                    required
                        .platform
                        .contains(&Need::NamedStageSessionContinuity),
                    named
                );
                assert_eq!(
                    required
                        .platform
                        .contains(&Need::WindowsNamespaceDurability),
                    platform == RecoveryPlatform::Windows
                );
                assert!(!required.action.is_empty());
            }
        }
    }

    #[test]
    fn recovery_operations_require_distinct_action_scoped_proofs() {
        let platform = RecoveryPlatform::MacOs;
        let resume = requirements(platform, RecoveryIntent::ResumeJob).action;
        let retry = requirements(platform, RecoveryIntent::RetryInterruptedEntry).action;
        let adopt = requirements(platform, RecoveryIntent::AdoptPublishedEntry).action;
        let remove = requirements(platform, RecoveryIntent::RemoveNamedStage).action;
        for action in [resume, retry, adopt] {
            assert!(action.contains(&Need::DurableSourceRevisions));
            assert!(action.contains(&Need::HistoricalDirectoryIdentity));
            assert!(action.contains(&Need::ResolvedPrefixAndReceiptContinuity));
        }
        for action in [resume, retry, adopt, remove] {
            assert!(action.contains(&Need::ResolvedInterruptedOutcome));
        }
        assert!(resume.contains(&Need::PendingEntryPreconditions));
        assert!(!retry.contains(&Need::PendingEntryPreconditions));
        for action in [resume, retry] {
            assert!(action.contains(&Need::ExclusiveDestinationCreation));
        }
        assert!(adopt.contains(&Need::AuthoritativePublicationProvenance));
        assert!(adopt.contains(&Need::ContentAndReceiptReconciliation));
        assert!(remove.contains(&Need::ExactOwnedStageAssociation));
        assert!(remove.contains(&Need::StageNoLongerNeeded));
        assert!(remove.contains(&Need::HandleBoundRemoval));
    }

    #[test]
    fn applicable_checklists_do_not_repeat_requirements() {
        for platform in [
            RecoveryPlatform::Linux,
            RecoveryPlatform::MacOs,
            RecoveryPlatform::Windows,
        ] {
            for intent in INTENTS {
                if let RecoveryDenialReason::RequirementsUnimplemented(required) =
                    denial_for(platform, intent).reason
                {
                    let all: Vec<_> = required
                        .common
                        .iter()
                        .chain(required.platform)
                        .chain(required.action)
                        .collect();
                    for (index, requirement) in all.iter().enumerate() {
                        assert!(!all[..index].contains(requirement));
                    }
                }
            }
        }
    }
}
