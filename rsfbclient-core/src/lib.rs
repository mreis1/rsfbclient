//! Types, traits and constants to abstract over the different
//! implementations of the firebird client

pub mod blob;
pub mod charset;
mod connection;
pub mod date_time;
pub(crate) mod error;
pub mod ibase;
pub mod services;
pub mod dbinfo;
mod params;
mod plan;
mod row;
mod transaction;

pub use blob::{BlobFetch, BlobReadHandle, BlobRef, BlobWriteHandle};
pub use charset::Charset;
pub use connection::*;
pub use error::FbError;
pub use params::*;
pub use plan::*;
pub use row::*;
pub use transaction::*;

#[derive(Debug, Clone)]
/// Sql parameter / column data
pub enum SqlType {
    Text(String),

    Integer(i64),

    /// Firebird 4+ `INT128` value.
    Int128(i128),

    Floating(f64),

    Timestamp(chrono::NaiveDateTime),

    Binary(Vec<u8>),

    /// Only works in fb >= 3.0
    Boolean(bool),

    /// A BLOB cell fetched without (all of) its content, see [`BlobFetch`].
    /// As a parameter, binds its `id` as the BLOB: the BLOB is not
    /// re-uploaded (this is how a BLOB written with `blob_create` /
    /// `blob_write` / `blob_finish` is attached to a statement).
    BlobRef(BlobRef),

    Null,
}

impl SqlType {
    /// Returns `true` if the type is `NULL`
    pub fn is_null(&self) -> bool {
        matches!(self, Null)
    }
}
