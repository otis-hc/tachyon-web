//! The on-disk certificate store: an owner-only directory holding generated keys, issued
//! certificates and ACME account credentials.

use crate::tls::backend::Zeroizing;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// A validated, owner-only certificate directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Store {
    dir: PathBuf,
}

impl Store {
    /// Creates `dir` (`0700` on Unix) if missing, then refuses it unless it is a real
    /// directory, owned by this user, with no group or other access.
    pub(crate) fn open(dir: &Path) -> std::io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            let _ = builder.mode(0o700);
        }
        builder.create(dir)?;
        validate_directory(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    /// Reads `name`, or `None` if it does not exist. Wiped on drop: most files hold keys.
    pub(crate) fn read(&self, name: &str) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        use std::io::Read as _;

        let path = self.dir.join(name);
        let rejected = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} is not a regular file or exceeds 1 MiB", path.display()),
            )
        };
        let linked = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !linked.file_type().is_file() {
            return Err(rejected());
        }
        let file = fs::File::open(&path)?;
        let opened = file.metadata()?;
        // The name may have been swapped for a link between the `lstat` and the `open`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (opened.dev(), opened.ino()) != (linked.dev(), linked.ino()) {
                return Err(rejected());
            }
        }
        if !opened.is_file() || opened.len() > MAX_FILE_SIZE {
            return Err(rejected());
        }
        // Sized up front: a buffer outgrown while reading is freed unwiped.
        let size = usize::try_from(opened.len()).unwrap_or(0).saturating_add(1);
        let mut contents = Zeroizing::new(Vec::with_capacity(size));
        let _ = file
            .take(MAX_FILE_SIZE.saturating_add(1))
            .read_to_end(&mut contents)?;
        if u64::try_from(contents.len()).map_or(true, |len| len > MAX_FILE_SIZE) {
            return Err(rejected());
        }
        Ok(Some(contents))
    }

    /// Atomically replaces `name` with `contents`, owner-only from the moment it exists.
    pub(crate) fn write(&self, name: &str, contents: &[u8]) -> std::io::Result<()> {
        write_private_file(&self.dir.join(name), contents)
    }

    /// Where `name` is kept.
    #[cfg(feature = "acme")]
    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// The PEM chain and key stored under `stem`: `{stem}.pem`, or else the `{stem}.crt` and
    /// `{stem}.key` pair earlier versions wrote. `None` if there is neither.
    pub(crate) fn read_certified(&self, stem: &str) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(pem) = self.read(&format!("{stem}.pem"))? {
            return Ok(Some(pem));
        }
        let (Some(cert), Some(key)) = (
            self.read(&format!("{stem}.crt"))?,
            self.read(&format!("{stem}.key"))?,
        ) else {
            return Ok(None);
        };
        Ok(Some(Zeroizing::new(
            [cert.as_slice(), b"\n", key.as_slice()].concat(),
        )))
    }

    /// Stores `chain` and `key` under `stem` as one `{stem}.pem`, replaced by a single rename so
    /// no crash can leave a certificate beside another's key, then removes any earlier pair.
    pub(crate) fn write_certified(
        &self,
        stem: &str,
        chain: &str,
        key: &str,
    ) -> std::io::Result<()> {
        let mut pem = Zeroizing::new(String::with_capacity(
            chain.len().saturating_add(key.len()).saturating_add(1),
        ));
        pem.push_str(chain);
        if !chain.ends_with('\n') {
            pem.push('\n');
        }
        pem.push_str(key);
        self.write(&format!("{stem}.pem"), pem.as_bytes())?;
        // Never read again once the `.pem` exists; removed so no stale key lingers.
        for legacy in ["crt", "key"] {
            let _ = fs::remove_file(self.dir.join(format!("{stem}.{legacy}")));
        }
        Ok(())
    }
}

/// Atomically replaces `path` with `contents`, owner-only (`0600` on Unix) from the moment
/// the temporary file is created — no window where a key or credential is readable by others,
/// and a symlink at `path` is replaced rather than followed.
fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "private file has no parent",
        )
    })?;
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "private file has no name")
    })?;

    for _ in 0..16 {
        let suffix = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            ".{}.{}.{}.tmp",
            name.to_string_lossy(),
            std::process::id(),
            suffix
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = options.mode(0o600);
        }

        let mut file = match options.open(&temp_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(contents)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp_path, path)?;
            // Persists the rename itself, so a crash cannot roll back to the old file.
            #[cfg(unix)]
            fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        return result;
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a private temporary file",
    ))
}

fn validate_directory(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "certificate store must be a real directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "certificate store must not grant group or other access",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if metadata.uid() != fs::metadata("/proc/self")?.uid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "certificate store is not owned by the current process user",
            ));
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::{Store, write_private_file};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    #[test]
    fn private_file_replaces_links_atomically_with_owner_only_permissions() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let target = dir.path().join("target");
        let secret = dir.path().join("secret");
        std::fs::write(&target, b"untouched").expect("write target");
        std::os::unix::fs::symlink(&target, &secret).expect("create symlink");

        let contents: [u8; 32] = rand::random();
        write_private_file(&secret, &contents).expect("write private file");

        assert_eq!(std::fs::read(&target).expect("read target"), b"untouched");
        assert_eq!(std::fs::read(&secret).expect("read secret"), contents);
        let metadata = std::fs::symlink_metadata(&secret).expect("inspect private file");
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn the_store_refuses_non_files_and_loose_permissions() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let store = dir.path().join("certs");
        let opened = Store::open(&store).expect("fresh store");
        assert!(
            opened
                .read("missing")
                .expect("absent is not an error")
                .is_none()
        );
        std::fs::create_dir(store.join("not-a-file")).expect("mkdir");
        assert!(opened.read("not-a-file").is_err());

        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&store, &link).expect("create symlink");
        assert!(Store::open(&link).is_err(), "a symlinked store is refused");

        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o750))
            .expect("loosen permissions");
        assert!(Store::open(&store).is_err());
    }

    /// A certificate and its key are one file, so one rename replaces both; the pair earlier
    /// versions wrote is still read, and removed once superseded.
    #[test]
    fn a_certificate_and_its_key_are_stored_as_one() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let store = Store::open(&dir.path().join("certs")).expect("fresh store");
        let stem = format!("{:x}", rand::random::<u64>());
        let blob = |label: &str| format!("{label}{:x}", rand::random::<u128>());
        let (cert, key) = (blob("cert"), blob("key"));
        assert!(store.read_certified(&stem).expect("readable").is_none());

        store
            .write(&format!("{stem}.crt"), cert.as_bytes())
            .expect("legacy cert");
        store
            .write(&format!("{stem}.key"), key.as_bytes())
            .expect("legacy key");
        let legacy = store
            .read_certified(&stem)
            .expect("readable")
            .expect("legacy pair");
        assert_eq!(*legacy, format!("{cert}\n{key}").into_bytes());

        let (cert, key) = (blob("cert"), blob("key"));
        store.write_certified(&stem, &cert, &key).expect("write");
        let stored = store
            .read_certified(&stem)
            .expect("readable")
            .expect("combined");
        assert_eq!(*stored, format!("{cert}\n{key}").into_bytes());
        for legacy in ["crt", "key"] {
            assert!(
                store
                    .read(&format!("{stem}.{legacy}"))
                    .expect("readable")
                    .is_none()
            );
        }
    }
}
