//! 凭据临时文件权限的原生边界；原子写入与回滚仍由 atomic_file 持有。
use std::fs::OpenOptions;

pub(crate) fn restrict_creation(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = options;
}

/// Restrict an SSH directory created for synced private keys to owner-only access.
pub(crate) fn restrict_ssh_directory(dir: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if dir.file_name().is_some_and(|name| name == ".ssh") {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
pub(crate) fn assert_private(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    #[cfg(not(unix))]
    assert!(path.is_file());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn private_write_restricts_new_and_replaced_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        crate::atomic_file::write_private(&path, b"first").unwrap();
        assert_private(&path);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        crate::atomic_file::write_private(&path, b"replacement").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        assert_private(&path);
    }

    #[test]
    fn restrict_ssh_directory_only_tightens_ssh_directories() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let ssh = root.path().join(".ssh");
        let other = root.path().join("keys");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).unwrap();
        restrict_ssh_directory(&ssh);
        restrict_ssh_directory(&other);
        assert_eq!(std::fs::metadata(&ssh).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&other).unwrap().permissions().mode() & 0o777, 0o755);
    }
}
