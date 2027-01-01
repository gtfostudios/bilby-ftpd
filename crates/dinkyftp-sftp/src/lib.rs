//! `dinkyftp-sftp` — Clean-room SFTP v3 (`draft-ietf-secsh-filexfer-02`) + OpenSSH extensions engine
//! and async SSH2 server (`russh`).

#![forbid(unsafe_code)]

pub mod server;
pub mod session;
pub mod wire;

pub use wire::SFTP_PROTOCOL_VERSION;
