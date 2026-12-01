//! Open metadata without blocking on a substituted FIFO.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

pub(super) fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_fifo_never_blocks_or_becomes_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("commondir");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
        let file = super::open(&path).unwrap();
        assert!(!file.metadata().unwrap().is_file());
        assert!(super::super::read(&path).is_err());
    }
}
