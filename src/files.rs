//! File system helpers.

use std::{fs, io, os::unix::fs::DirBuilderExt, path::Path};

/// Creates a directory that only the current user can access, along with its
/// parents. A directory that exists is left as it is.
pub(crate) fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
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
    use std::os::unix::fs::symlink;

    use super::*;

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
