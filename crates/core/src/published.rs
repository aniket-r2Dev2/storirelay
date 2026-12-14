//! Bounded post-publication readback from the same authorized destination.
//! Evidence is local and point-in-time, not durable identity or cloud sync.

use crate::local_copy::LocalDestination;
use crate::provider::ObjectKey;
use crate::provider_io::{CommitEvidence, DestinationName, ProviderError};
use crate::transfer::{BUFFER_SIZE, Sha256Digest, TransferReceipt};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationError {
    Cancelled,
    UnsupportedEvidence,
    Open(ProviderError),
    Read,
    InvalidIoCount,
    SizeMismatch,
    ChecksumMismatch,
}

/// Local published bytes matched the staged transfer receipt at readback.
/// Cannot be constructed by merely committing a private stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedReceipt {
    transfer: TransferReceipt,
}

impl PublishedReceipt {
    pub fn transfer(&self) -> &TransferReceipt {
        &self.transfer
    }
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), PublicationError> {
    if cancel.load(Ordering::Acquire) {
        Err(PublicationError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn verify_reader(
    reader: &mut dyn Read,
    receipt: &TransferReceipt,
    cancel: &AtomicBool,
) -> Result<(), PublicationError> {
    let mut remaining = receipt.bytes;
    let mut buffer = [0u8; BUFFER_SIZE];
    let mut digest = Sha256::new();
    loop {
        check_cancel(cancel)?;
        let wanted = remaining.saturating_add(1).min(BUFFER_SIZE as u64) as usize;
        let count = reader
            .read(&mut buffer[..wanted])
            .map_err(|_| PublicationError::Read)?;
        if count > wanted {
            return Err(PublicationError::InvalidIoCount);
        }
        check_cancel(cancel)?;
        if count == 0 {
            break;
        }
        if count as u64 > remaining {
            return Err(PublicationError::SizeMismatch);
        }
        remaining -= count as u64;
        digest.update(&buffer[..count]);
    }
    if remaining != 0 {
        return Err(PublicationError::SizeMismatch);
    }
    if Sha256Digest::from_bytes(digest.finalize().into()) != receipt.sha256 {
        return Err(PublicationError::ChecksumMismatch);
    }
    check_cancel(cancel)
}

/// Independently reopen the published name relative to the destination's
/// authorized directory, not a caller-supplied alternate reader or pathname.
/// Compare exact length and SHA-256 against a trusted receipt. No mutation.
/// The namespace must be trusted/quiescent; verification is not a freeze
/// of the name or its contents, and does not confirm remote persistence.
pub fn verify_published(
    destination: &LocalDestination,
    parent: &ObjectKey,
    name: &DestinationName,
    receipt: TransferReceipt,
    cancel: &AtomicBool,
) -> Result<PublishedReceipt, PublicationError> {
    check_cancel(cancel)?;
    if receipt.evidence != CommitEvidence::LocalOnly {
        return Err(PublicationError::UnsupportedEvidence);
    }
    let mut reader = destination
        .open_published(parent, name)
        .map_err(PublicationError::Open)?;
    if reader.expected_bytes() != receipt.bytes {
        return Err(PublicationError::SizeMismatch);
    }
    verify_reader(&mut reader, &receipt, cancel)?;
    Ok(PublishedReceipt { transfer: receipt })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    fn receipt(data: &[u8]) -> TransferReceipt {
        TransferReceipt {
            bytes: data.len() as u64,
            expected_size_matched: true,
            sha256: Sha256Digest::from_bytes(Sha256::digest(data).into()),
            expected_checksum_matched: false,
            evidence: CommitEvidence::LocalOnly,
        }
    }

    #[test]
    fn verifies_exact_bytes_and_empty_content() {
        for data in [vec![], vec![13; BUFFER_SIZE * 2 + 1]] {
            assert_eq!(
                verify_reader(
                    &mut Cursor::new(&data),
                    &receipt(&data),
                    &AtomicBool::new(false)
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn rejects_truncation_excess_and_same_size_corruption() {
        for (data, error) in [
            (b"ab".as_slice(), PublicationError::SizeMismatch),
            (b"abcd".as_slice(), PublicationError::SizeMismatch),
            (b"xyz".as_slice(), PublicationError::ChecksumMismatch),
        ] {
            assert_eq!(
                verify_reader(
                    &mut Cursor::new(data),
                    &receipt(b"abc"),
                    &AtomicBool::new(false)
                ),
                Err(error)
            );
        }
    }

    struct Fault(bool);
    impl Read for Fault {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                Ok(buf.len() + 1)
            } else {
                Err(io::Error::other("synthetic"))
            }
        }
    }

    #[test]
    fn rejects_read_errors_and_invalid_counts() {
        for (flag, error) in [
            (false, PublicationError::Read),
            (true, PublicationError::InvalidIoCount),
        ] {
            assert_eq!(
                verify_reader(&mut Fault(flag), &receipt(b"abc"), &AtomicBool::new(false)),
                Err(error)
            );
        }
    }

    struct Cancelling<'a>(&'a AtomicBool);
    impl Read for Cancelling<'_> {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.0.store(true, Ordering::Release);
            Ok(0)
        }
    }

    #[test]
    fn cancellation_during_final_read_does_not_certify_publication() {
        let cancel = AtomicBool::new(false);
        assert_eq!(
            verify_reader(&mut Cancelling(&cancel), &receipt(b""), &cancel),
            Err(PublicationError::Cancelled)
        );
    }
}
