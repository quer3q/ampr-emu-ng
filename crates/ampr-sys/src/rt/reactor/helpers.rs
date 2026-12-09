//! Native batch/micro slot helpers, SCE error-code mapping and AIO read descriptor preparation.

use super::*;

pub(crate) const fn apr_read_completion_window_exhausted(
    latestSubmitted: u64,
    completed: u64,
    capacity: u64,
) -> bool {
    latestSubmitted >= completed && latestSubmitted - completed >= capacity
}

/// Volatile release word inside the submitted range (access via read/write_volatile).
pub(crate) unsafe fn apr_native_batch_release_ptr(slot: *mut AprNativeBatchSlot) -> *mut u64 {
    unsafe {
        (addr_of_mut!((*slot).commands) as *mut u8).add(kAprNativeBatchReleaseOffset as usize)
            as *mut u64
    }
}

pub(crate) unsafe fn apr_native_batch_progress_ptr(slot: *mut AprNativeBatchSlot) -> *mut u64 {
    unsafe {
        (addr_of_mut!((*slot).commands) as *mut u8).add(kAprNativeBatchProgressOffset as usize)
            as *mut u64
    }
}

pub(crate) fn apr_native_micro_slot(slot: usize) -> *mut AprNativeMicroSlot {
    if slot >= kAprCommandBufferLiveMax {
        return null_mut();
    }
    unsafe { (g_apr_native_micro_pool.get() as *mut AprNativeMicroSlot).add(slot) }
}

pub(crate) fn apr_native_batch_slot(lane: usize, bufferIndex: usize) -> *mut AprNativeBatchSlot {
    if lane >= kAprPriorityArrayCount as usize
        || bufferIndex >= kAprNativeBatchBufferCountPerLane as usize
    {
        return null_mut();
    }
    let slot = lane * kAprNativeBatchBufferCountPerLane as usize + bufferIndex;
    unsafe { (g_apr_native_batch_pool.get() as *mut AprNativeBatchSlot).add(slot) }
}

pub(crate) const fn apr_native_batch_token(groupIndex: u32) -> u64 {
    kAprNativeBatchTokenBase + groupIndex as u64 + 1
}

/// APR 0 -> HIGH, 1..3 -> MID, 4..6 -> LOW (fixed, no load-based remap).
pub(crate) fn apr_aio_priority_from_apr(prio: u8) -> c_int {
    match prio {
        0 => SCE_KERNEL_AIO_PRIORITY_HIGH,
        1..=3 => SCE_KERNEL_AIO_PRIORITY_MID,
        _ => SCE_KERNEL_AIO_PRIORITY_LOW,
    }
}

pub(crate) fn apr_aio_api_rc_to_sce(rc: c_int) -> c_int {
    if rc == 0 || (rc as u32 & 0xFFFF0000) == 0x80020000 {
        return rc;
    }
    ampr_sce_errno_from_posix(rc.wrapping_abs())
}

pub(crate) fn apr_aio_submit_sce_rc_is_deferred(rc: c_int) -> bool {
    rc == SCE_KERNEL_ERROR_EAGAIN
}

pub(crate) fn apr_fd_acquire_sce_rc_is_deferred(rc: c_int) -> bool {
    rc == SCE_KERNEL_ERROR_EAGAIN || rc == SCE_KERNEL_ERROR_EMFILE || rc == SCE_KERNEL_ERROR_ENFILE
}

pub(crate) fn apr_aio_completion_sce_rc_is_retryable(rc: c_int) -> bool {
    rc == SCE_KERNEL_ERROR_EAGAIN || rc == SCE_KERNEL_ERROR_EBUSY || rc == SCE_KERNEL_ERROR_EINTR
}

pub(crate) fn apr_aio_result_to_sce(value: i64) -> c_int {
    if value >= 0 {
        return 0;
    }
    let rc = value as c_int;
    if (rc as u32 & 0xFFFF0000) == 0x80020000 {
        return rc;
    }
    let err = if value > -256 { (-value) as c_int } else { EIO };
    ampr_sce_errno_from_posix(err)
}

pub(crate) fn apr_file_id_is_invalid(fileId: u32) -> bool {
    fileId == 0 || fileId == SCE_AMPR_APR_FILEID_INVALID
}

pub(crate) fn apr_file_id_lookup_error(fileId: u32) -> c_int {
    if apr_file_id_is_invalid(fileId) {
        SCE_AMPR_ERROR_APR_INVALIDFILEID
    } else {
        SCE_AMPR_ERROR_APR_UNAVAILABLEFILEID
    }
}

/// The rc for a failed `ampr_index_get_entry_view*` of `fileId`: SCE EIO
/// for an index read error (an I/O failure, not a bad file id; the command
/// result still maps it, `apr_backend_read_error_to_apr`), else the file
/// id lookup error.
pub(crate) fn apr_entry_view_error(fileId: u32, rc: c_int) -> c_int {
    if rc == -EIO {
        SCE_KERNEL_ERROR_EIO
    } else {
        apr_file_id_lookup_error(fileId)
    }
}

pub(crate) fn apr_result_is_ampr_error(rc: c_int) -> bool {
    (rc as u32 & 0xffffff00) == 0x81912000
}

pub(crate) fn apr_backend_read_error_to_apr(rc: c_int) -> c_int {
    if rc == 0 || apr_result_is_ampr_error(rc) {
        rc
    } else if rc == SCE_KERNEL_ERROR_EFAULT {
        SCE_AMPR_ERROR_APR_MEMORYFAULTWRITEBUFFERADDRESS
    } else {
        SCE_AMPR_ERROR_APR_UNAVAILABLEFILEID
    }
}

pub(crate) fn apr_backend_read_error_is_missing_path(rc: c_int) -> bool {
    rc == SCE_KERNEL_ERROR_ENOENT || rc == SCE_KERNEL_ERROR_ENOTDIR
}

// ---- debug text of a failed read preparation ----

/// Writes the NUL-terminated trace text "software-read-prepare fid=<hex>
/// off=<hex> len=<hex> size=<hex|?> <path>" into `buf` and returns its start.
/// What does not fit (a long path) is cut, and the text always ends in a NUL
/// inside `buf`, whatever `buf` held before. The numbers come first so
/// `fs_fail`'s 128-byte dedup key keeps them.
fn prepare_failure_text(
    buf: &mut [u8],
    fileId: u32,
    offset: u64,
    length: u64,
    size: Option<u64>,
    path: &[u8],
) -> *const c_char {
    let mut n = 0usize;
    let mut put = |s: &[u8]| {
        let room = buf.len().saturating_sub(1 + n);
        let k = s.len().min(room);
        buf[n..n + k].copy_from_slice(&s[..k]);
        n += k;
    };
    let hex = |put: &mut dyn FnMut(&[u8]), v: u64| {
        let digits = (64 - (v | 1).leading_zeros()).div_ceil(4);
        for i in (0..digits).rev() {
            put(&[b"0123456789abcdef"[((v >> (i * 4)) & 0xf) as usize]]);
        }
    };
    put(b"software-read-prepare fid=");
    hex(&mut put, fileId as u64);
    put(b" off=");
    hex(&mut put, offset);
    put(b" len=");
    hex(&mut put, length);
    put(b" size=");
    match size {
        Some(s) => hex(&mut put, s),
        None => put(b"?"),
    }
    put(b" ");
    put(path);
    // n <= buf.len() - 1: `put` leaves the last byte free.
    buf[n] = 0;
    buf.as_ptr().cast()
}

/// The reason text of a failed `apr_prepare_aio_read_desc` for the debug
/// trace's `E` line: the read, the size the index has for the file and the
/// file's path, so a read past the end of a file names it. One index read, on
/// the failure only. A release build keeps the plain reason. The text is built
/// in `text`, which the caller keeps until the event is logged (`fs_event`
/// copies it).
pub(crate) fn apr_prepare_failure_reason(
    text: &mut [u8; 128],
    fileId: u32,
    offset: u64,
    length: u64,
) -> *const c_char {
    if !cfg!(feature = "mem_report") {
        return c"software-read-prepare".as_ptr();
    }
    let mut entry: FileEntryView = unsafe { core::mem::zeroed() };
    let mut path: crate::rt::fd_cache::EntryPath = [0; ampr_format::source::PATH_BUF];
    let rc = unsafe { ampr_index_get_entry_view_path(fileId, &mut entry, &mut path) };
    if rc != 0 || entry.path.is_null() {
        return prepare_failure_text(text, fileId, offset, length, None, b"");
    }
    let name = unsafe {
        core::slice::from_raw_parts(entry.path.cast::<u8>(), entry.path_length as usize)
    };
    prepare_failure_text(text, fileId, offset, length, Some(entry.size as u64), name)
}

pub(crate) fn apr_prepare_aio_read_desc(
    _jobId: u64,
    fileId: u32,
    buffer: *mut c_void,
    length: u64,
    offset: u64,
    errorOff: u32,
    out: &mut AprAioReadDesc,
    outRc: &mut c_int,
) -> bool {
    *outRc = 0;
    if buffer.is_null() {
        *outRc = SCE_AMPR_ERROR_APR_MEMORYFAULTWRITEBUFFERADDRESS;
        return false;
    }
    if length == 0 || offset > kAprAioRequestOffsetMax {
        *outRc = SCE_AMPR_ERROR_APR_INVALIDFILEOFFSET;
        return false;
    }
    let mut entry: FileEntryView = unsafe { core::mem::zeroed() };
    let rc = unsafe { ampr_index_get_entry_view(fileId, &mut entry) };
    if rc != 0 {
        *outRc = apr_entry_view_error(fileId, rc);
        return false;
    }
    let fileSize = entry.size as u64;
    if offset > fileSize || length > fileSize - offset {
        *outRc = SCE_AMPR_ERROR_APR_INVALIDFILEOFFSET;
        return false;
    }
    *out = AprAioReadDesc {
        fileId,
        buffer,
        length,
        offset,
        errorOff,
        fileSize: entry.size,
        fileMetadataValid: true,
        ..AprAioReadDesc::default()
    };
    true
}

pub(crate) const fn apr_read_is_single_quantum_full_file(
    offset: u64,
    length: u64,
    fileSize: u64,
) -> bool {
    fileSize != 0
        && offset == 0
        && length == fileSize
        && fileSize <= AMPR_EMU_APR_AIO_DISPATCH_QUANTUM_BYTES as u64
}

const _: () = {
    const Q: u64 = AMPR_EMU_APR_AIO_DISPATCH_QUANTUM_BYTES as u64;
    assert!(apr_read_is_single_quantum_full_file(0, Q, Q));
    assert!(!apr_read_is_single_quantum_full_file(0, Q + 1, Q + 1));
    assert!(!apr_read_is_single_quantum_full_file(0, Q / 2, Q));
};

#[cfg(test)]
mod prepare_failure_tests {
    use super::*;

    fn text(buf: &mut [u8], size: Option<u64>, path: &[u8]) -> String {
        let p = prepare_failure_text(buf, 0x5a, 0x1000, 0x200, size, path);
        unsafe { core::ffi::CStr::from_ptr(p) }
            .to_str()
            .unwrap()
            .into()
    }

    /// The numbers are hex, the size is the index's, the path follows.
    #[test]
    fn names_the_read_the_size_and_the_file() {
        let mut buf = [0u8; 128];
        assert_eq!(
            text(&mut buf, Some(0x800), b"/app0/a/b.pak"),
            "software-read-prepare fid=5a off=1000 len=200 size=800 /app0/a/b.pak"
        );
        assert_eq!(
            text(&mut buf, None, b""),
            "software-read-prepare fid=5a off=1000 len=200 size=? "
        );
        let p = prepare_failure_text(&mut buf, 0, 0, 0, Some(0), b"");
        let s = unsafe { core::ffi::CStr::from_ptr(p) }.to_str().unwrap();
        assert_eq!(s, "software-read-prepare fid=0 off=0 len=0 size=0 ");
    }

    /// A long path or a small buffer is cut, never overrun, and the text
    /// stays NUL-terminated.
    #[test]
    fn a_long_path_is_cut_and_the_text_ends_in_nul() {
        let long = [b'x'; 400];
        let mut buf = [0u8; 128];
        let s = text(&mut buf, Some(u64::MAX), &long);
        assert_eq!(s.len(), 127);
        assert!(s.starts_with(
            "software-read-prepare fid=5a off=1000 len=200 size=ffffffffffffffff "
        ));
        assert_eq!(buf[127], 0);
        let mut small = [0u8; 24];
        let s = text(&mut small, Some(1), b"/app0/x");
        assert_eq!((s.as_str(), small[23]), ("software-read-prepare f", 0));
    }
}
