//!
//! Rust Firebird Client
//!
//! BLOB streaming and lazy fetch primitives over the native fbclient
//!

use rsfbclient_core::{
    blob::{parse_blob_total_length, BLOB_INFO_TOTAL_LENGTH, MAX_BLOB_SEGMENT},
    BlobReadHandle, BlobWriteHandle, FbError,
};

use crate::{ibase, ibase::IBase, status::Status};

/// The quad of a blob id as one `u64` (high word first, as on the wire)
pub(crate) fn quad_to_id(quad: ibase::GDS_QUAD_t) -> u64 {
    ((quad.gds_quad_high as u32 as u64) << 32) | quad.gds_quad_low as u64
}

/// Inverse of [`quad_to_id`]
pub(crate) fn id_to_quad(id: u64) -> ibase::GDS_QUAD_t {
    ibase::GDS_QUAD_t {
        gds_quad_high: (id >> 32) as u32 as ibase::ISC_LONG,
        gds_quad_low: id as u32,
    }
}

/// Opens the blob `id` and asks its total length
pub(crate) fn open<T: IBase>(
    ibase: &T,
    status: &mut Status,
    db: &mut ibase::isc_db_handle,
    tr: &mut ibase::isc_tr_handle,
    id: u64,
) -> Result<BlobReadHandle, FbError> {
    let mut quad = id_to_quad(id);
    let mut raw: ibase::isc_blob_handle = 0;

    unsafe {
        if ibase.isc_open_blob()(&mut status[0], db, tr, &mut raw, &mut quad) != 0 {
            return Err(status.as_error(ibase));
        }
    }

    match total_length(ibase, status, &mut raw) {
        Ok(total_len) => Ok(BlobReadHandle {
            raw,
            id,
            total_len,
            eof: false,
        }),
        Err(e) => {
            // Best effort: the length error is the one worth reporting.
            let mut close_status = Status::default();
            unsafe { ibase.isc_close_blob()(&mut close_status[0], &mut raw) };
            Err(e)
        }
    }
}

/// `isc_blob_info` for the total length
fn total_length<T: IBase>(
    ibase: &T,
    status: &mut Status,
    raw: &mut ibase::isc_blob_handle,
) -> Result<u64, FbError> {
    let mut buffer = [0_u8; 32];

    unsafe {
        if ibase.isc_blob_info()(
            &mut status[0],
            raw,
            BLOB_INFO_TOTAL_LENGTH.len() as i16,
            BLOB_INFO_TOTAL_LENGTH.as_ptr() as *const _,
            buffer.len() as i16,
            buffer.as_mut_ptr() as *mut _,
        ) != 0
        {
            return Err(status.as_error(ibase));
        }
    }

    parse_blob_total_length(&buffer)
}

/// Reads up to `max` bytes, from where the last read stopped
pub(crate) fn read<T: IBase>(
    ibase: &T,
    status: &mut Status,
    handle: &mut BlobReadHandle,
    max: usize,
) -> Result<(Vec<u8>, bool), FbError> {
    let mut out = Vec::new();
    let mut segment = vec![0_u8; max.min(MAX_BLOB_SEGMENT)];

    while out.len() < max && !handle.eof {
        let want = (max - out.len()).min(MAX_BLOB_SEGMENT);
        let mut loaded: u16 = 0;

        let ret = unsafe {
            ibase.isc_get_segment()(
                &mut status[0],
                &mut handle.raw,
                &mut loaded,
                want as u16,
                segment.as_mut_ptr() as *mut _,
            )
        };
        let loaded = (loaded as usize).min(want);

        // 0: a whole segment; isc_segment: the buffer was filled before the
        // end of the segment; isc_segstr_eof: no more data.
        if ret == 0 || ret == ibase::isc_segment as ibase::ISC_STATUS {
            out.extend_from_slice(&segment[..loaded]);
        } else if ret == ibase::isc_segstr_eof as ibase::ISC_STATUS {
            out.extend_from_slice(&segment[..loaded]);
            handle.eof = true;
        } else {
            return Err(status.as_error(ibase));
        }
    }

    Ok((out, handle.eof))
}

/// Closes a blob opened for reading
pub(crate) fn close<T: IBase>(
    ibase: &T,
    status: &mut Status,
    mut handle: BlobReadHandle,
) -> Result<(), FbError> {
    unsafe {
        if ibase.isc_close_blob()(&mut status[0], &mut handle.raw) != 0 {
            return Err(status.as_error(ibase));
        }
    }
    Ok(())
}

/// Opens the blob, reads its length and first `bytes`, closes it:
/// `(total_len, data, eof)`
pub(crate) fn preview<T: IBase>(
    ibase: &T,
    db: &mut ibase::isc_db_handle,
    tr: &mut ibase::isc_tr_handle,
    id: u64,
    bytes: u32,
) -> Result<(u64, Vec<u8>, bool), FbError> {
    let mut status = Status::default();
    let mut handle = open(ibase, &mut status, db, tr, id)?;
    let total_len = handle.total_len;

    let read = read(ibase, &mut status, &mut handle, bytes as usize);
    let closed = close(ibase, &mut status, handle);
    let (data, eof) = read?;
    closed?;

    Ok((total_len, data, eof))
}

/// Creates a blob for writing
pub(crate) fn create<T: IBase>(
    ibase: &T,
    status: &mut Status,
    db: &mut ibase::isc_db_handle,
    tr: &mut ibase::isc_tr_handle,
) -> Result<BlobWriteHandle, FbError> {
    let mut quad = id_to_quad(0);
    let mut raw: ibase::isc_blob_handle = 0;

    unsafe {
        if ibase.isc_create_blob()(&mut status[0], db, tr, &mut raw, &mut quad) != 0 {
            return Err(status.as_error(ibase));
        }
    }

    Ok(BlobWriteHandle {
        raw,
        id: quad_to_id(quad),
    })
}

/// Appends `data`, in segments of at most `MAX_BLOB_SEGMENT` bytes
pub(crate) fn write<T: IBase>(
    ibase: &T,
    status: &mut Status,
    handle: &BlobWriteHandle,
    data: &[u8],
) -> Result<(), FbError> {
    let mut raw = handle.raw;

    for segment in data.chunks(MAX_BLOB_SEGMENT) {
        unsafe {
            if ibase.isc_put_segment()(
                &mut status[0],
                &mut raw,
                segment.len() as u16,
                segment.as_ptr() as *const _,
            ) != 0
            {
                return Err(status.as_error(ibase));
            }
        }
    }

    Ok(())
}

/// Closes a blob being created, keeping it; returns its id
pub(crate) fn finish<T: IBase>(
    ibase: &T,
    status: &mut Status,
    handle: BlobWriteHandle,
) -> Result<u64, FbError> {
    let mut raw = handle.raw;

    unsafe {
        if ibase.isc_close_blob()(&mut status[0], &mut raw) != 0 {
            return Err(status.as_error(ibase));
        }
    }

    Ok(handle.id)
}

/// Drops a blob being created
pub(crate) fn cancel<T: IBase>(
    ibase: &T,
    status: &mut Status,
    handle: BlobWriteHandle,
) -> Result<(), FbError> {
    let mut raw = handle.raw;

    unsafe {
        if ibase.isc_cancel_blob()(&mut status[0], &mut raw) != 0 {
            return Err(status.as_error(ibase));
        }
    }

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn quad_and_id_round_trip() {
        let quad = ibase::GDS_QUAD_t {
            gds_quad_high: -2,
            gds_quad_low: 0x8000_0001,
        };
        let id = quad_to_id(quad);
        assert_eq!(id, 0xFFFF_FFFE_8000_0001);

        let back = id_to_quad(id);
        assert_eq!(back.gds_quad_high, -2);
        assert_eq!(back.gds_quad_low, 0x8000_0001);

        let small = id_to_quad(0x0000_0081_0000_0002);
        assert_eq!((small.gds_quad_high, small.gds_quad_low), (0x81, 2));
    }
}
