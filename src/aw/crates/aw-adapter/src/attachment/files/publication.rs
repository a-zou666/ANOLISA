//! Dispose of displaced settings only after publication and verification succeed.

use crate::Result;
use std::path::Path;
use tempfile::NamedTempFile;

pub(super) fn complete(
    mut displaced: NamedTempFile,
    verify: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    // After exchange this path owns user settings, not a disposable candidate.
    // Disarm Drop before sync or reads: any error must leave recovery possible.
    displaced.disable_cleanup(true);
    let retained = displaced.path().to_owned();
    if let Err(error) = verify(&retained) {
        return Err(format!(
            "native settings were published, but {error}; displaced settings retained at {}; review before retrying",
            retained.display()
        )
        .into());
    }
    displaced.close().map_err(|error| {
        format!(
            "native settings were published, but displaced settings cleanup at {} failed: {error}; review before retrying",
            retained.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    #[test]
    fn failed_publication_sync_retains_displaced_settings() {
        let directory = tempfile::tempdir().unwrap();
        let mut displaced = NamedTempFile::new_in(directory.path()).unwrap();
        displaced.write_all(b"concurrent native settings").unwrap();
        let retained = displaced.path().to_owned();
        let error = complete(displaced, |_| {
            Err(std::io::Error::other("injected directory sync failure").into())
        })
        .unwrap_err();
        assert!(
            retained.exists(),
            "publication error deleted displaced settings"
        );
        assert_eq!(fs::read(&retained).unwrap(), b"concurrent native settings");
        assert!(error
            .to_string()
            .contains("injected directory sync failure"));
        assert!(error.to_string().contains(retained.to_str().unwrap()));
    }

    #[test]
    fn failed_displaced_read_retains_settings() {
        let directory = tempfile::tempdir().unwrap();
        let mut displaced = NamedTempFile::new_in(directory.path()).unwrap();
        displaced.write_all(&[0xff]).unwrap();
        let retained = displaced.path().to_owned();
        let error = complete(displaced, |path| {
            fs::read_to_string(path)?;
            Ok(())
        })
        .unwrap_err();
        assert!(retained.exists(), "read error deleted displaced settings");
        assert_eq!(fs::read(&retained).unwrap(), [0xff]);
        assert!(error.to_string().contains(retained.to_str().unwrap()));
    }

    #[test]
    fn concurrent_edit_retains_the_displaced_contents() {
        let directory = tempfile::tempdir().unwrap();
        let mut displaced = NamedTempFile::new_in(directory.path()).unwrap();
        displaced.write_all(b"native edit").unwrap();
        let retained = displaced.path().to_owned();
        let error = complete(displaced, |path| {
            if fs::read(path)? != b"original settings" {
                return Err("configuration changed at publication".into());
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(fs::read(&retained).unwrap(), b"native edit");
        assert!(error
            .to_string()
            .contains("configuration changed at publication"));
        assert!(error.to_string().contains(retained.to_str().unwrap()));
    }

    #[test]
    fn successful_verification_removes_only_the_displaced_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let live = directory.path().join("settings.json");
        fs::write(&live, b"published settings").unwrap();
        let mut displaced = NamedTempFile::new_in(directory.path()).unwrap();
        displaced.write_all(b"original settings").unwrap();
        let snapshot = displaced.path().to_owned();
        complete(displaced, |path| {
            assert_eq!(fs::read(path)?, b"original settings");
            Ok(())
        })
        .unwrap();
        assert!(!snapshot.exists());
        assert_eq!(fs::read(live).unwrap(), b"published settings");
    }
}
