//! Narrow Windows native filesystem boundary. Handle-relative filesystem operations; no ambient path opens.
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg(windows)]

use std::fs::File;
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_INFORMATION, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileDispositionInformation, FileRenameInformation, NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_DATA, GetFileInformationByHandle,
    GetFileType, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

mod privacy;

const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_DONT_REPARSE: u32 = 0x1000;

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidInput)
}

fn denied() -> io::Error {
    io::Error::from(io::ErrorKind::PermissionDenied)
}

fn info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut result = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: File owns a live handle; result is writable for the documented
    // output struct. Read the output only after Win32 reports success.
    unsafe {
        if GetFileType(file.as_raw_handle()) != FILE_TYPE_DISK {
            return Err(denied());
        }
        if GetFileInformationByHandle(file.as_raw_handle(), result.as_mut_ptr()) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result.assume_init())
    }
}

fn checked_info(file: &File, directory: bool) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let value = info(file)?;
    if value.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (value.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && value.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    Ok(value)
}

/// Validate the authorized root without opening any pathname.
pub fn validate_directory(root: &File) -> io::Result<()> {
    checked_info(root, true).map(|_| ())
}

/// Return the local volume serial and file index of a non-reparse directory.
pub fn directory_identity(root: &File) -> io::Result<(u32, u64)> {
    let value = checked_info(root, true)?;
    Ok((
        value.dwVolumeSerialNumber,
        (u64::from(value.nFileIndexHigh) << 32) | u64::from(value.nFileIndexLow),
    ))
}

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.ends_with([' ', '.'])
        && name.len() <= 255
        && !name.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

fn open_component(parent: &File, name: &str, directory: bool) -> io::Result<File> {
    open_component_with(parent, name, directory, 0, FILE_SHARE_READ)
}

fn open_component_with(
    parent: &File,
    name: &str,
    directory: bool,
    extra_access: u32,
    share: u32,
) -> io::Result<File> {
    if !valid_component(name) {
        return Err(invalid());
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len() * 2).map_err(|_| invalid())?;
    let mut unicode = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    let mut status_block = MaybeUninit::<IO_STATUS_BLOCK>::zeroed();
    let mut handle: HANDLE = null_mut();
    let access = (if directory {
        FILE_LIST_DIRECTORY
    } else {
        FILE_READ_DATA
    }) | FILE_READ_ATTRIBUTES
        | SYNCHRONIZE
        | extra_access;
    let kind = if directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    // SAFETY: all input pointers refer to live initialized objects, the UTF-16
    // buffer remains valid during this synchronous call, and the output pointers
    // are writable. Only the successful call transfers ownership of a handle.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            status_block.as_mut_ptr(),
            null(),
            0,
            share,
            FILE_OPEN,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    // Require exact synchronous success; never retry with weaker flags.
    if status != 0 || handle.is_null() {
        return Err(match status as u32 {
            0xc0000034 | 0xc000003a => io::Error::from(io::ErrorKind::NotFound),
            0xc0000043 => io::Error::from(io::ErrorKind::WouldBlock),
            _ => denied(),
        });
    }
    // SAFETY: successful NtCreateFile returned a new owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Open one existing non-reparse child directory relative to an authorized
/// parent. No creation, write access or fallback to an ambient path.
pub fn open_child_directory(parent: &File, name: &str) -> io::Result<File> {
    let volume = directory_identity(parent)?.0;
    let child = open_component(parent, name, true)?;
    if directory_identity(&child)?.0 != volume {
        return Err(denied());
    }
    Ok(child)
}

/// Open a regular file by individual relative components. All intermediate
/// directory handles stay open with delete/write sharing denied until the final
/// file is opened. The caller owns root authorization; the result is authority
/// to the opened file object, not a guarantee about future pathnames.
/// No support for network filesystem semantics is asserted.
pub fn open_read(root: &File, parts: &[&str]) -> io::Result<File> {
    if parts.is_empty() || parts.len() > 128 || !parts.iter().all(|p| valid_component(p)) {
        return Err(invalid());
    }
    let volume = checked_info(root, true)?.dwVolumeSerialNumber;
    let mut directories: Vec<File> = Vec::new();
    for (index, name) in parts.iter().enumerate() {
        let directory = index + 1 != parts.len();
        let parent = directories.last().unwrap_or(root);
        let child = open_component(parent, name, directory)?;
        if checked_info(&child, directory)?.dwVolumeSerialNumber != volume {
            return Err(denied());
        }
        if !directory {
            return Ok(child);
        }
        directories.push(child);
    }
    Err(invalid())
}

fn status_error(status: i32) -> io::Error {
    match status as u32 {
        0xc0000034 | 0xc000003a => io::Error::from(io::ErrorKind::NotFound),
        0xc0000035 => io::Error::from(io::ErrorKind::AlreadyExists),
        0xc0000043 => io::Error::from(io::ErrorKind::WouldBlock),
        _ => denied(),
    }
}

/// Require an owner-only protected DACL on a non-reparse directory.
pub fn validate_private_directory(file: &File) -> io::Result<()> {
    checked_info(file, true)?;
    privacy::validate(file)
}

/// Require an owner-only protected DACL on a single-link regular stage.
pub fn validate_private_stage(file: &File) -> io::Result<()> {
    checked_info(file, false)?;
    privacy::validate(file)
}

/// Observe an already opened non-reparse, single-link regular file.
/// No pathname lookup or durable identity guarantee.
pub fn regular_file_identity(file: &File) -> io::Result<(u32, u64)> {
    let value = checked_info(file, false)?;
    Ok((
        value.dwVolumeSerialNumber,
        (u64::from(value.nFileIndexHigh) << 32) | u64::from(value.nFileIndexLow),
    ))
}

/// Return identity of an opened private non-reparse, single-link stage.
/// This is advisory native metadata, not durable file identity.
pub fn private_stage_identity(file: &File) -> io::Result<(u32, u64)> {
    validate_private_stage(file)?;
    let value = checked_info(file, false)?;
    Ok((
        value.dwVolumeSerialNumber,
        (u64::from(value.nFileIndexHigh) << 32) | u64::from(value.nFileIndexLow),
    ))
}

/// Check the staging identity and its private DACL, not ambient paths.
pub fn validate_destination(root: &File, staging: &File) -> io::Result<()> {
    let root = checked_info(root, true)?;
    validate_private_directory(staging)?;
    let staging = checked_info(staging, true)?;
    if root.dwVolumeSerialNumber != staging.dwVolumeSerialNumber
        || (root.nFileIndexHigh, root.nFileIndexLow)
            == (staging.nFileIndexHigh, staging.nFileIndexLow)
    {
        return Err(invalid());
    }
    Ok(())
}

/// Create an exclusive stage with no sharing, using
/// an explicit protected process-user DACL. There is no overwrite fallback.
pub fn create_stage(staging: &File, name: &str) -> io::Result<File> {
    validate_private_directory(staging)?;
    let parent = checked_info(staging, true)?;
    let descriptor = privacy::descriptor()?;
    if !valid_component(name) {
        return Err(invalid());
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len() * 2).map_err(|_| invalid())?;
    let mut unicode = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: staging.as_raw_handle(),
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.as_ptr(),
        SecurityQualityOfService: null_mut(),
    };
    let mut status_block = MaybeUninit::<IO_STATUS_BLOCK>::zeroed();
    let mut handle: HANDLE = null_mut();
    // SAFETY: all input and output buffers are live for the synchronous call.
    // FILE_CREATE creates a new file only; success transfers handle ownership.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_READ_DATA
                | FILE_WRITE_DATA
                | FILE_READ_ATTRIBUTES
                | DELETE
                | SYNCHRONIZE
                | privacy::SECURITY_READ,
            &attributes,
            status_block.as_mut_ptr(),
            null(),
            0,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status != 0 || handle.is_null() {
        return Err(status_error(status));
    }
    // SAFETY: successful synchronous creation returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    match checked_info(&file, false) {
        Ok(value)
            if value.dwVolumeSerialNumber == parent.dwVolumeSerialNumber
                && validate_private_stage(&file).is_ok() =>
        {
            Ok(file)
        }
        _ => {
            delete_stage(&file)?;
            Err(denied())
        }
    }
}

/// Mark the opened stage for deletion on close. No path lookup is involved.
pub fn delete_stage(file: &File) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFORMATION { DeleteFile: 1 };
    let mut status_block = MaybeUninit::<IO_STATUS_BLOCK>::zeroed();
    // SAFETY: the handle is live and both buffers are valid for the call.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            status_block.as_mut_ptr(),
            (&info as *const FILE_DISPOSITION_INFORMATION).cast(),
            size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(status_error(status))
    }
}

// FILE_RENAME_INFORMATION has a variable UTF-16 tail. This fixed-capacity
// representation uses the documented C layout and a bounded one-component name.
#[repr(C)]
struct RenameBuffer {
    replace_if_exists: u32,
    root_directory: HANDLE,
    filename_length: u32,
    filename: [u16; 255],
}

const _: () = {
    assert!(
        std::mem::offset_of!(RenameBuffer, root_directory)
            == std::mem::offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
    );
    assert!(
        std::mem::offset_of!(RenameBuffer, filename_length)
            == std::mem::offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
    );
    assert!(
        std::mem::offset_of!(RenameBuffer, filename)
            == std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName)
    );
};

/// Rename the actual opened stage relative to the authorized target handle.
/// ReplaceIfExists is false; never retry with replacement or a path fallback.
/// The stage must remain private until publication.
pub fn publish_stage(file: &File, root: &File, name: &str) -> io::Result<()> {
    if !valid_component(name) {
        return Err(invalid());
    }
    validate_private_stage(file)?;
    let source = checked_info(file, false)?;
    let target = checked_info(root, true)?;
    if source.dwVolumeSerialNumber != target.dwVolumeSerialNumber {
        return Err(invalid());
    }
    let wide: Vec<u16> = name.encode_utf16().collect();
    if wide.len() > 255 {
        return Err(invalid());
    }
    let mut buffer = RenameBuffer {
        replace_if_exists: 0,
        root_directory: root.as_raw_handle(),
        filename_length: (wide.len() * 2) as u32,
        filename: [0; 255],
    };
    buffer.filename[..wide.len()].copy_from_slice(&wide);
    let mut status_block = MaybeUninit::<IO_STATUS_BLOCK>::zeroed();
    // SAFETY: repr(C) matches the native FILE_RENAME_INFORMATION header;
    // buffer contains the entire bounded UTF-16 tail. Both handles remain live.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            status_block.as_mut_ptr(),
            (&buffer as *const RenameBuffer).cast(),
            size_of::<RenameBuffer>() as u32,
            FileRenameInformation,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(status_error(status))
    }
}

/// Create one directory relative to a preauthorized parent. FILE_CREATE
/// refuses existing entries and returns the newly created directory handle.
/// ACL inheritance is a caller precondition. Do not retry failures blindly.
pub fn create_directory(parent: &File, name: &str) -> io::Result<File> {
    create_directory_impl(parent, name, false)
}

/// Create a fresh directory with an explicit process-user-only protected DACL.
/// The caller authorizes the parent and excludes hostile namespace changes.
pub fn create_private_directory(parent: &File, name: &str) -> io::Result<File> {
    create_directory_impl(parent, name, true)
}

fn create_directory_impl(parent: &File, name: &str, private: bool) -> io::Result<File> {
    let descriptor = if private {
        Some(privacy::descriptor()?)
    } else {
        None
    };
    let root = checked_info(parent, true)?;
    if !valid_component(name) {
        return Err(invalid());
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(wide.len() * 2).map_err(|_| invalid())?;
    let mut unicode = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &mut unicode,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor
            .as_ref()
            .map_or(null_mut(), privacy::PrivateDescriptor::as_ptr),
        SecurityQualityOfService: null_mut(),
    };
    let mut status_block = MaybeUninit::<IO_STATUS_BLOCK>::zeroed();
    let mut handle: HANDLE = null_mut();
    // SAFETY: the initialized attributes and UTF-16 name remain live for
    // the synchronous native call. Output pointers are valid and writable.
    // Successful FILE_CREATE transfers ownership of the new directory handle.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_LIST_DIRECTORY
                | FILE_READ_ATTRIBUTES
                | FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | SYNCHRONIZE
                | if private { privacy::SECURITY_READ } else { 0 },
            &attributes,
            status_block.as_mut_ptr(),
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if status != 0 || handle.is_null() {
        return Err(status_error(status));
    }
    // SAFETY: success returned a newly owned handle.
    let file = unsafe { File::from_raw_handle(handle) };
    if checked_info(&file, true)?.dwVolumeSerialNumber != root.dwVolumeSerialNumber {
        return Err(denied());
    }
    if private {
        validate_private_directory(&file)?;
    }
    Ok(file)
}

/// Open a private session directory relative to its authorized parent.
/// Permit existing directory handles, but not delete sharing.
pub fn open_private_session(parent: &File, name: &str) -> io::Result<File> {
    validate_private_directory(parent)?;
    let file = open_component_with(
        parent,
        name,
        true,
        privacy::SECURITY_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?;
    validate_private_directory(&file)?;
    if directory_identity(parent)?.0 != directory_identity(&file)?.0 {
        return Err(denied());
    }
    Ok(file)
}

/// Open a private regular staging object with no sharing. A sharing
/// violation is busy evidence, never proof of an interrupted operation.
pub fn open_private_remnant(parent: &File, name: &str) -> io::Result<File> {
    validate_private_directory(parent)?;
    let file = open_component_with(parent, name, false, privacy::SECURITY_READ, 0)?;
    validate_private_stage(&file)?;
    if checked_info(&file, false)?.dwVolumeSerialNumber != directory_identity(parent)?.0 {
        return Err(denied());
    }
    Ok(file)
}
