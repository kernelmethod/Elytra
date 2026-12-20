//! File system helpers.

use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use rustix::process::getuid;

/// Creates a directory that only the current user can access, along with its
/// parents. A directory that exists is left as it is.
pub(crate) fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Checks that nobody but the current user can access a directory or replace what
/// is in it. The path itself can't be a symlink.
pub(crate) fn check_private_directory(path: &Path) -> Result<(), String> {
    let path_name = path.display();
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("couldn't check {path_name}: {error}"))?;
    if !metadata.is_dir() {
        return Err(format!("{path_name} isn't a directory"));
    }
    if metadata.uid() != getuid().as_raw() {
        return Err(format!("{path_name} belongs to another user"));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(format!(
            "other users can access {path_name}; its mode must be 0700"
        ));
    }
    Ok(())
}

/// Deletes a directory if it exists, without following symlinks.
pub(crate) fn remove_directory(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    #[test]
    fn private_directories_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/private");
        create_private_directory(&path).unwrap();
        check_private_directory(&path).unwrap();

        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        let error = check_private_directory(&link).unwrap_err();
        assert!(error.contains("isn't a directory"), "{error}");

        for mode in [0o750, 0o701, 0o1777] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = check_private_directory(&path).unwrap_err();
            assert!(error.contains("must be 0700"), "{error}");
        }

        // The tests don't run as root.
        let error = check_private_directory(Path::new("/proc")).unwrap_err();
        assert!(error.contains("another user"), "{error}");
        assert!(check_private_directory(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn removing_a_directory_keeps_what_its_symlinks_point_to() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let doomed = dir.path().join("doomed");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), "").unwrap();
        create_private_directory(&doomed.join("nested")).unwrap();
        symlink(&outside, doomed.join("nested/link")).unwrap();

        remove_directory(&doomed).unwrap();
        assert!(!doomed.exists());
        assert!(outside.join("file").exists());
        remove_directory(&doomed).unwrap();
    }
}
