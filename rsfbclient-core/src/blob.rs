//! Lazy BLOB support: how a query fetches its BLOB cells ([`BlobFetch`]),
//! the reference a lazily fetched cell carries ([`BlobRef`]), and the handles
//! of the streaming primitives (`blob_open` / `blob_read` / … on the
//! connection).
//!
//! A BLOB id is the 8-byte quad the server hands out, as one `u64`: the high
//! word (`gds_quad_high`) in the upper 32 bits, the low word
//! (`gds_quad_low`) in the lower 32. That is how the wire protocol carries
//! it (XDR big-endian quad), and the native client builds the same number
//! from its `GDS_QUAD_t`, so an id is interchangeable between the two
//! clients (not between attachments: an id is only meaningful to the
//! attachment and transaction context that produced it, or one allowed to
//! read the row it came from).

use crate::{ibase, Charset, FbError};

/// How the BLOB cells of a query are fetched. Set per connection with
/// `set_blob_fetch`; it stays until changed. NULL BLOBs are
/// [`SqlType::Null`](crate::SqlType::Null) in every mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlobFetch {
    /// Read every BLOB whole, as `SqlType::Text` (sub_type 1) or
    /// `SqlType::Binary`. The default, and the historical behaviour.
    #[default]
    Full,
    /// Every non-NULL BLOB cell becomes [`SqlType::BlobRef`](crate::SqlType::BlobRef)
    /// with its total length and up to `bytes` bytes of content (the pure
    /// Rust client caps a preview at one segment buffer, 65533 bytes). The
    /// cost per BLOB is bounded whatever its size.
    Preview { bytes: u32 },
    /// No BLOB I/O at all: every non-NULL cell becomes a `BlobRef` with no
    /// length and no preview. (BLOBs the server inlined with the row,
    /// Firebird 5.0.2+, still report their length, for free.)
    Reference,
}

/// A BLOB cell fetched without its content (see [`BlobFetch`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlobRef {
    /// The BLOB id (the quad as one `u64`, see the module docs). Read it
    /// with `blob_open`; bind the `BlobRef` as a parameter to store the same
    /// BLOB again without re-uploading it.
    pub id: u64,
    /// Text BLOB (decoded with the connection charset). Same rule as the
    /// client's own text/binary split for `Full`: the pure Rust client
    /// treats every sub_type but 0 as text, the native one only sub_type 1.
    pub text: bool,
    /// Total length in bytes, when it was asked (`Preview`) or known for
    /// free (inlined BLOBs).
    pub total_len: Option<u64>,
    /// The first bytes of the content, raw; never longer than asked.
    pub preview: Vec<u8>,
    /// Text BLOBs: `preview` decoded with the connection charset. When the
    /// preview cut a multi-byte character, the partial character is
    /// dropped. `None` for binary BLOBs, or when the bytes do not decode.
    pub preview_text: Option<String>,
    /// `preview` holds the whole value.
    pub complete: bool,
}

impl BlobRef {
    /// A reference without content (`BlobFetch::Reference`).
    pub fn reference(id: u64, text: bool) -> Self {
        BlobRef {
            id,
            text,
            total_len: None,
            preview: Vec::new(),
            preview_text: text.then(String::new),
            complete: false,
        }
    }

    /// A reference with a preview: `data` is what was read from the start
    /// of the BLOB (already at most the preview size), `eof` whether the
    /// read reached the end.
    ///
    /// A known `total_len` decides completeness: `data` is the whole value
    /// exactly when it is that long. A read that fills its buffer to the
    /// last byte does not see the end (the server says EOF on the *next*
    /// request), so `eof` alone would call such a preview cut. `eof` only
    /// decides when the length is unknown.
    pub fn with_preview(
        id: u64,
        text: bool,
        total_len: Option<u64>,
        data: Vec<u8>,
        eof: bool,
        charset: &Charset,
    ) -> Self {
        let complete = match total_len {
            Some(total) => total == data.len() as u64,
            None => eof,
        };
        let total_len = if complete && total_len.is_none() {
            Some(data.len() as u64)
        } else {
            total_len
        };
        let preview_text = if text {
            decode_preview(charset, &data, complete)
        } else {
            None
        };
        BlobRef {
            id,
            text,
            total_len,
            preview: data,
            preview_text,
            complete,
        }
    }

    /// A BLOB whose whole content is at hand (inlined by the server):
    /// keeps the first `max` bytes as the preview, or none for `Reference`.
    pub fn from_content(
        id: u64,
        text: bool,
        content: &[u8],
        mode: BlobFetch,
        charset: &Charset,
    ) -> Self {
        let max = match mode {
            BlobFetch::Preview { bytes } => bytes as usize,
            _ => 0,
        };
        let take = content.len().min(max);
        Self::with_preview(
            id,
            text,
            Some(content.len() as u64),
            content[..take].to_vec(),
            take == content.len(),
            charset,
        )
    }
}

/// Decode a text preview. A preview cut short (`complete == false`) may end
/// in the middle of a multi-byte character: up to 3 trailing bytes are
/// dropped until it decodes. `None` when it still does not.
pub fn decode_preview(charset: &Charset, data: &[u8], complete: bool) -> Option<String> {
    if let Ok(s) = charset.decode(data) {
        return Some(s);
    }
    if complete {
        return None;
    }
    (1..=3.min(data.len())).find_map(|cut| charset.decode(&data[..data.len() - cut]).ok())
}

/// The blob info request for the total length, as sent by `blob_open` and
/// the preview fetch.
pub const BLOB_INFO_TOTAL_LENGTH: [u8; 2] = [
    ibase::isc_info_blob_total_length as u8,
    ibase::isc_info_end as u8,
];

/// The total length out of an `isc_blob_info` / `op_info_blob` reply:
/// `tag, u16 LE length, LE integer` items ending in `isc_info_end`.
pub fn parse_blob_total_length(reply: &[u8]) -> Result<u64, FbError> {
    let mut i = 0usize;
    while i < reply.len() {
        let tag = reply[i] as u32;
        i += 1;
        if tag == ibase::isc_info_end {
            break;
        }
        if tag == ibase::isc_info_truncated {
            return Err("blob info: the reply was truncated".into());
        }
        let len = reply
            .get(i..i + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
            .ok_or_else(|| FbError::from("blob info: malformed reply"))?;
        i += 2;
        let data = reply
            .get(i..i + len)
            .ok_or_else(|| FbError::from("blob info: malformed reply"))?;
        i += len;
        if tag == ibase::isc_info_error {
            return Err("blob info: the server did not answer the total length".into());
        }
        if tag == ibase::isc_info_blob_total_length {
            if len > 8 {
                return Err("blob info: total length wider than 64 bits".into());
            }
            let mut a = [0u8; 8];
            a[..len].copy_from_slice(data);
            return Ok(u64::from_le_bytes(a));
        }
    }
    Err("blob info: no total length in the reply".into())
}

/// An open BLOB, for reading (`blob_open`). Read it with `blob_read`, then
/// hand it back to `blob_close`. A handle that is dropped without being
/// closed stays open on the server until its transaction ends.
///
/// The fields are for client implementations; users only read them.
#[derive(Debug)]
pub struct BlobReadHandle {
    /// The client's handle for the open BLOB.
    pub raw: u32,
    /// The BLOB id it was opened from.
    pub id: u64,
    /// Total length in bytes (`isc_info_blob_total_length`).
    pub total_len: u64,
    /// The end of the BLOB was reached: further reads return nothing.
    pub eof: bool,
}

/// A BLOB being written (`blob_create`). Fill it with `blob_write`, then
/// `blob_finish` it (keeps it, giving its id) or `blob_cancel` it.
///
/// The fields are for client implementations; users only read them.
#[derive(Debug)]
pub struct BlobWriteHandle {
    /// The client's handle for the BLOB being created.
    pub raw: u32,
    /// The id the BLOB will have once finished.
    pub id: u64,
}

/// Largest segment `blob_write` sends (the segment length is 16 bits).
pub const MAX_BLOB_SEGMENT: usize = 65535;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charset::{UTF_8, WIN_1252};

    #[test]
    fn total_length_is_read_from_the_info_reply() {
        // tag 6, len 4, 1_000_000 LE, end
        let reply = [6, 4, 0, 0x40, 0x42, 0x0f, 0x00, 1];
        assert_eq!(parse_blob_total_length(&reply).unwrap(), 1_000_000);

        // 8-byte value, after an unrelated item (num_segments)
        let mut reply = vec![4, 2, 0, 3, 0];
        reply.extend([6, 8, 0]);
        reply.extend(5_000_000_000u64.to_le_bytes());
        reply.push(1);
        assert_eq!(parse_blob_total_length(&reply).unwrap(), 5_000_000_000);
    }

    #[test]
    fn a_blob_info_reply_without_the_length_is_an_error() {
        assert!(parse_blob_total_length(&[1]).is_err());
        assert!(parse_blob_total_length(&[2]).is_err());
        assert!(parse_blob_total_length(&[6, 4, 0, 1]).is_err());
        assert!(parse_blob_total_length(&[ibase::isc_info_error as u8, 0, 0, 1]).is_err());
        assert_eq!(
            BLOB_INFO_TOTAL_LENGTH,
            [ibase::isc_info_blob_total_length as u8, 1]
        );
    }

    #[test]
    fn a_cut_multibyte_char_is_dropped_from_the_preview() {
        // "héé" = 68 c3 a9 c3 a9; cut after the first byte of the 2nd é
        let data = "héé".as_bytes()[..4].to_vec();
        let r = BlobRef::with_preview(7, true, Some(5), data.clone(), false, &UTF_8);
        assert_eq!(r.preview, data, "raw bytes are kept as read");
        assert_eq!(r.preview_text.as_deref(), Some("hé"));
        assert!(!r.complete);

        // a 4-byte char cut after 3 bytes
        let data = "a😀".as_bytes()[..4].to_vec();
        assert_eq!(decode_preview(&UTF_8, &data, false).as_deref(), Some("a"));

        // a complete value that does not decode is not trimmed
        assert_eq!(decode_preview(&UTF_8, &[0x61, 0xc3], true), None);
        // garbage in the middle is not hidden by trimming
        assert_eq!(
            decode_preview(&UTF_8, &[0xff, 0x61, 0x62, 0x63, 0x64], false),
            None
        );
        // single-byte charsets never need trimming
        assert_eq!(
            decode_preview(&WIN_1252, &[0x80], false).as_deref(),
            Some("€")
        );
    }

    #[test]
    fn preview_completeness() {
        let r = BlobRef::with_preview(1, false, Some(3), vec![1, 2, 3], false, &UTF_8);
        assert!(r.complete, "length matches the total");
        assert_eq!(r.preview_text, None, "binary has no text");

        let r = BlobRef::with_preview(1, false, None, vec![1, 2], true, &UTF_8);
        assert!(r.complete);
        assert_eq!(r.total_len, Some(2), "eof tells the length");

        let r = BlobRef::with_preview(1, true, Some(10), b"abc".to_vec(), false, &UTF_8);
        assert!(!r.complete);
        assert_eq!(r.preview_text.as_deref(), Some("abc"));

        // A preview that filled its buffer exactly: no EOF seen, but the
        // length says it is all there, and the text is decoded as complete
        // (a trailing multi-byte char is not trimmed).
        let data = "abcé".as_bytes().to_vec();
        let r = BlobRef::with_preview(1, true, Some(5), data, false, &UTF_8);
        assert!(r.complete);
        assert_eq!(r.preview_text.as_deref(), Some("abcé"));

        // EOF reported, but the known length is longer: not complete.
        let r = BlobRef::with_preview(1, false, Some(9), vec![1, 2], true, &UTF_8);
        assert!(!r.complete);
        assert_eq!(r.total_len, Some(9));
    }

    #[test]
    fn inlined_content_respects_the_mode() {
        let content = b"hello world";
        let r = BlobRef::from_content(9, true, content, BlobFetch::Preview { bytes: 5 }, &UTF_8);
        assert_eq!(r.preview, b"hello");
        assert_eq!(r.total_len, Some(11));
        assert!(!r.complete);

        let r = BlobRef::from_content(9, true, content, BlobFetch::Preview { bytes: 64 }, &UTF_8);
        assert!(r.complete);
        assert_eq!(r.preview_text.as_deref(), Some("hello world"));

        let r = BlobRef::from_content(9, false, content, BlobFetch::Reference, &UTF_8);
        assert!(r.preview.is_empty());
        assert_eq!(r.total_len, Some(11));
        assert!(!r.complete);

        let r = BlobRef::from_content(9, false, b"", BlobFetch::Reference, &UTF_8);
        assert!(
            r.complete,
            "an empty BLOB is complete with an empty preview"
        );
    }

    #[test]
    fn a_plain_reference_carries_nothing() {
        let r = BlobRef::reference(42, false);
        assert_eq!((r.id, r.total_len, r.complete), (42, None, false));
        assert!(r.preview.is_empty() && r.preview_text.is_none());
        assert_eq!(
            BlobRef::reference(1, true).preview_text.as_deref(),
            Some("")
        );
        assert_eq!(BlobFetch::default(), BlobFetch::Full);
    }
}
