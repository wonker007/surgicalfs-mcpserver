use crate::errors::{ErrorCode, SurgicalError, SurgicalResult};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Live file-size limits. Atomics so the control plane (`POST /admin/limits`) can
/// change them at runtime: every `PathGuard` clone holding the same `Arc` sees the
/// new values on its next check, with no restart. The values are independent, so
/// `Relaxed` ordering is sufficient.
#[derive(Debug)]
pub struct SizeLimits {
    /// `[security] max_file_size` — applies to every size-checked tool.
    max_file_size: AtomicU64,
    /// `[security] max_pdf_file_size` for `pdf_info`/`pdf_extract`. `0` = unset,
    /// i.e. PDFs follow `max_file_size`.
    max_pdf_file_size: AtomicU64,
    /// `[security] max_image_file_size` for `read_media_file` and the pictures
    /// inside a deck (`pptx_image`). `0` = unset (follow `max_file_size`).
    max_image_file_size: AtomicU64,
    /// `[security] max_pptx_file_size` for the three `pptx_*` tools. `0` = unset
    /// (follow `max_file_size`).
    max_pptx_file_size: AtomicU64,
}

impl SizeLimits {
    /// Bounds accepted for a runtime change (`POST /admin/limits`) or a limits
    /// sidecar: 1 MiB ..= 1 GiB. Tools read whole files into memory, so the
    /// ceiling guards against an accidental multi-GB limit.
    pub const MIN: u64 = 1 << 20;
    pub const MAX: u64 = 1 << 30;

    pub fn in_bounds(value: u64) -> bool {
        (Self::MIN..=Self::MAX).contains(&value)
    }

    /// `None` for any per-type override = that type follows `max_file_size`.
    pub fn new(
        max_file_size: u64,
        max_pdf_file_size: Option<u64>,
        max_image_file_size: Option<u64>,
        max_pptx_file_size: Option<u64>,
    ) -> Self {
        Self {
            max_file_size: AtomicU64::new(max_file_size),
            max_pdf_file_size: AtomicU64::new(max_pdf_file_size.unwrap_or(0)),
            max_image_file_size: AtomicU64::new(max_image_file_size.unwrap_or(0)),
            max_pptx_file_size: AtomicU64::new(max_pptx_file_size.unwrap_or(0)),
        }
    }

    /// Replace all four limits. `None` for a per-type override = follow
    /// `max_file_size`.
    pub fn set(
        &self,
        max_file_size: u64,
        max_pdf_file_size: Option<u64>,
        max_image_file_size: Option<u64>,
        max_pptx_file_size: Option<u64>,
    ) {
        self.max_file_size.store(max_file_size, Ordering::Relaxed);
        self.max_pdf_file_size
            .store(max_pdf_file_size.unwrap_or(0), Ordering::Relaxed);
        self.max_image_file_size
            .store(max_image_file_size.unwrap_or(0), Ordering::Relaxed);
        self.max_pptx_file_size
            .store(max_pptx_file_size.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size.load(Ordering::Relaxed)
    }

    fn override_of(slot: &AtomicU64) -> Option<u64> {
        match slot.load(Ordering::Relaxed) {
            0 => None,
            n => Some(n),
        }
    }

    /// The PDF override, or `None` when PDFs follow `max_file_size`.
    pub fn pdf_override(&self) -> Option<u64> {
        Self::override_of(&self.max_pdf_file_size)
    }

    /// The limit actually enforced for PDFs.
    pub fn effective_pdf_file_size(&self) -> u64 {
        self.pdf_override().unwrap_or_else(|| self.max_file_size())
    }

    /// The image override, or `None` when images follow `max_file_size`.
    pub fn image_override(&self) -> Option<u64> {
        Self::override_of(&self.max_image_file_size)
    }

    /// The limit actually enforced for images.
    pub fn effective_image_file_size(&self) -> u64 {
        self.image_override()
            .unwrap_or_else(|| self.max_file_size())
    }

    /// The PowerPoint override, or `None` when decks follow `max_file_size`.
    pub fn pptx_override(&self) -> Option<u64> {
        Self::override_of(&self.max_pptx_file_size)
    }

    /// The limit actually enforced for PowerPoint decks.
    pub fn effective_pptx_file_size(&self) -> u64 {
        self.pptx_override().unwrap_or_else(|| self.max_file_size())
    }
}

/// Which size limit a file is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeKind {
    /// `max_file_size`.
    General,
    /// `max_pdf_file_size` (falls back to `max_file_size`).
    Pdf,
    /// `max_image_file_size` (falls back to `max_file_size`).
    #[allow(dead_code)] // the image tools read through `read_file_bounded`
    Image,
    /// `max_pptx_file_size` (falls back to `max_file_size`).
    Pptx,
}

/// A file opened once, held to the length it had when its size limit was
/// checked: reads stop there and `SeekFrom::End` is relative to it, so growing or
/// rewriting the file afterwards changes nothing a reader can reach beyond it.
#[derive(Debug)]
pub struct BoundedFile {
    file: std::fs::File,
    len: u64,
    pos: u64,
}

impl BoundedFile {
    /// The checked length (the file's size when it was opened).
    pub fn len(&self) -> u64 {
        self.len
    }

    #[allow(dead_code)] // pairs with `len`
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::io::Read for BoundedFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Seek;
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - self.pos).unwrap_or(usize::MAX));
        // Keep the handle's position in step with ours (a seek past the end may
        // have left it elsewhere).
        self.file.seek(std::io::SeekFrom::Start(self.pos))?;
        let n = self.file.read(&mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for BoundedFile {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let target = match to {
            std::io::SeekFrom::Start(n) => Some(n),
            std::io::SeekFrom::End(d) => self.len.checked_add_signed(d),
            std::io::SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        let target = target.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek out of range")
        })?;
        self.pos = target;
        Ok(target)
    }
}

/// Files opened through [`PathGuard::open_bounded`] on this thread (tests count
/// them to prove a tool opens its file once).
#[cfg(test)]
#[allow(clippy::missing_const_for_thread_local)] // it is const; the lint misfires on the macro
mod open_count {
    std::thread_local!(pub static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
}
#[cfg(test)]
pub(crate) use open_count::OPENS;

/// Security guard that validates all file paths against an allowlist.
#[derive(Debug, Clone)]
pub struct PathGuard {
    allowed_dirs: Vec<PathBuf>,
    follow_symlinks: bool,
    /// Live size limits, shared (via `Arc`) by every clone and — in HTTP mode —
    /// by `SharedState`, so control-plane changes apply immediately.
    limits: Arc<SizeLimits>,
    /// `[security] allow_legacy_spreadsheets` (boot-time only).
    allow_legacy_spreadsheets: bool,
}

impl PathGuard {
    pub fn new(
        allowed_directories: &[String],
        follow_symlinks: bool,
        max_file_size: u64,
    ) -> SurgicalResult<Self> {
        let mut allowed_dirs = Vec::new();
        for dir in allowed_directories {
            let canonical = dunce::canonicalize(dir).map_err(|e| {
                SurgicalError::new(
                    ErrorCode::PathDenied,
                    format!("Cannot canonicalize allowed directory '{}': {}", dir, e),
                    "Ensure the directory exists and is accessible.",
                )
            })?;
            allowed_dirs.push(canonical);
        }
        Ok(Self {
            allowed_dirs,
            follow_symlinks,
            limits: Arc::new(SizeLimits::new(max_file_size, None, None, None)),
            allow_legacy_spreadsheets: false,
        })
    }

    /// Allow (or keep refusing) legacy `.xls` / `.ods` spreadsheets.
    pub fn with_allow_legacy_spreadsheets(mut self, allow: bool) -> Self {
        self.allow_legacy_spreadsheets = allow;
        self
    }

    /// Are legacy `.xls` / `.ods` spreadsheets allowed on this server?
    pub fn allow_legacy_spreadsheets(&self) -> bool {
        self.allow_legacy_spreadsheets
    }

    /// Override the PDF size limit. `None` keeps it equal to `max_file_size`.
    pub fn with_max_pdf_file_size(self, max_pdf_file_size: Option<u64>) -> Self {
        let l = &self.limits;
        l.set(
            l.max_file_size(),
            max_pdf_file_size,
            l.image_override(),
            l.pptx_override(),
        );
        self
    }

    /// Override the image size limit. `None` keeps it equal to `max_file_size`.
    pub fn with_max_image_file_size(self, max_image_file_size: Option<u64>) -> Self {
        let l = &self.limits;
        l.set(
            l.max_file_size(),
            l.pdf_override(),
            max_image_file_size,
            l.pptx_override(),
        );
        self
    }

    /// Override the PowerPoint size limit. `None` keeps it equal to `max_file_size`.
    pub fn with_max_pptx_file_size(self, max_pptx_file_size: Option<u64>) -> Self {
        let l = &self.limits;
        l.set(
            l.max_file_size(),
            l.pdf_override(),
            l.image_override(),
            max_pptx_file_size,
        );
        self
    }

    /// Replace this guard's limits with a shared handle (HTTP mode: the
    /// `SharedState` instance the control plane mutates).
    pub fn with_size_limits(mut self, limits: Arc<SizeLimits>) -> Self {
        self.limits = limits;
        self
    }

    /// Validate a path against the allowlist. Returns the canonicalized path.
    pub fn validate(&self, path: &str) -> SurgicalResult<PathBuf> {
        // Reject null bytes
        if path.contains('\0') {
            return Err(SurgicalError::new(
                ErrorCode::PathDenied,
                "Path contains null bytes.",
                "Remove null bytes from the path.",
            ));
        }

        let input_path = Path::new(path);

        // Canonicalize the path
        let canonical =
            dunce::canonicalize(input_path).map_err(|_| SurgicalError::file_not_found(path))?;

        // Check symlinks if not allowed
        if !self.follow_symlinks {
            self.check_symlinks(input_path, &canonical)?;
        }

        // Check against allowlist using proper path component comparison
        let allowed = self
            .allowed_dirs
            .iter()
            .any(|allowed_dir| path_starts_with_ci(&canonical, allowed_dir));

        if !allowed {
            return Err(SurgicalError::path_denied(path));
        }

        Ok(canonical)
    }

    /// Validate a path that may not exist yet (for write operations).
    /// Validates the parent directory instead.
    pub fn validate_new(&self, path: &str) -> SurgicalResult<PathBuf> {
        if path.contains('\0') {
            return Err(SurgicalError::new(
                ErrorCode::PathDenied,
                "Path contains null bytes.",
                "Remove null bytes from the path.",
            ));
        }

        let input_path = Path::new(path);

        // For new files, validate the parent directory
        let parent = input_path.parent().ok_or_else(|| {
            SurgicalError::new(
                ErrorCode::PathDenied,
                format!("Cannot determine parent directory of '{}'", path),
                "Provide a full file path.",
            )
        })?;

        let canonical_parent = dunce::canonicalize(parent).map_err(|_| {
            SurgicalError::new(
                ErrorCode::FileNotFound,
                format!("Parent directory does not exist: '{}'", parent.display()),
                "Create the parent directory first.",
            )
        })?;

        if !self.follow_symlinks {
            self.check_symlinks(parent, &canonical_parent)?;
        }

        let allowed = self
            .allowed_dirs
            .iter()
            .any(|allowed_dir| path_starts_with_ci(&canonical_parent, allowed_dir));

        if !allowed {
            return Err(SurgicalError::path_denied(path));
        }

        // Build the full canonical path for the new file
        let file_name = input_path.file_name().ok_or_else(|| {
            SurgicalError::new(
                ErrorCode::PathDenied,
                "Path has no file name component.",
                "Provide a valid file path.",
            )
        })?;

        Ok(canonical_parent.join(file_name))
    }

    /// Check file size against the configured maximum.
    pub fn check_size(&self, path: &Path) -> SurgicalResult<u64> {
        Self::check_size_against(path, self.limits.max_file_size(), "max_file_size")
    }

    /// Check a PDF's size against the PDF limit (`max_pdf_file_size`).
    #[allow(dead_code)] // the PDF tools now check on the open handle (`open_bounded`)
    pub fn check_pdf_size(&self, path: &Path) -> SurgicalResult<u64> {
        Self::check_size_against(
            path,
            self.limits.effective_pdf_file_size(),
            "max_pdf_file_size",
        )
    }

    /// Check an image's size against the image limit (`max_image_file_size`).
    pub fn check_image_size(&self, path: &Path) -> SurgicalResult<u64> {
        Self::check_size_against(
            path,
            self.limits.effective_image_file_size(),
            "max_image_file_size",
        )
    }

    /// Check a PowerPoint deck's size against the deck limit (`max_pptx_file_size`).
    #[allow(dead_code)] // the deck tools now check on the open handle (`open_bounded`)
    pub fn check_pptx_size(&self, path: &Path) -> SurgicalResult<u64> {
        Self::check_size_against(
            path,
            self.limits.effective_pptx_file_size(),
            "max_pptx_file_size",
        )
    }

    /// The image size limit currently in force (a picture inside a deck is held
    /// to the same cap as a standalone image file).
    pub fn effective_image_limit(&self) -> u64 {
        self.limits.effective_image_file_size()
    }

    fn check_size_against(path: &Path, max: u64, config_key: &str) -> SurgicalResult<u64> {
        let metadata = std::fs::metadata(path).map_err(|e| {
            SurgicalError::io_error(
                &e,
                &format!("Cannot read metadata for '{}'", path.display()),
            )
        })?;
        let size = metadata.len();
        if size > max {
            return Err(SurgicalError::file_too_large(
                &path.display().to_string(),
                size,
                max,
                config_key,
            ));
        }
        Ok(size)
    }

    /// The size limit (bytes) and its config key for a kind of file.
    fn limit_for(&self, kind: SizeKind) -> (u64, &'static str) {
        match kind {
            SizeKind::General => (self.limits.max_file_size(), "max_file_size"),
            SizeKind::Pdf => (self.limits.effective_pdf_file_size(), "max_pdf_file_size"),
            SizeKind::Image => (
                self.limits.effective_image_file_size(),
                "max_image_file_size",
            ),
            SizeKind::Pptx => (self.limits.effective_pptx_file_size(), "max_pptx_file_size"),
        }
    }

    /// Open a file ONCE and hold every later read to the size it had when its
    /// limit was checked: the size comes from the open handle (not from a second
    /// look-up by path), and the returned [`BoundedFile`] never reads past it. A
    /// file swapped or grown after this call cannot make a reader do more than
    /// the limit allows.
    pub fn open_bounded(&self, path: &Path, kind: SizeKind) -> SurgicalResult<BoundedFile> {
        #[cfg(test)]
        OPENS.with(|n| n.set(n.get() + 1));
        let (max, key) = self.limit_for(kind);
        let file = std::fs::File::open(path)
            .map_err(|e| SurgicalError::io_error(&e, "Cannot open file"))?;
        let size = file
            .metadata()
            .map_err(|e| {
                SurgicalError::io_error(
                    &e,
                    &format!("Cannot read metadata for '{}'", path.display()),
                )
            })?
            .len();
        if size > max {
            return Err(SurgicalError::file_too_large(
                &path.display().to_string(),
                size,
                max,
                key,
            ));
        }
        Ok(BoundedFile {
            file,
            len: size,
            pos: 0,
        })
    }

    /// Read a whole file exactly once (see [`PathGuard::open_bounded`]).
    /// `before_read` runs with the checked size before anything is read — e.g.
    /// to reserve work memory for it — and its result is returned with the bytes.
    pub fn read_once<T>(
        &self,
        path: &Path,
        kind: SizeKind,
        before_read: impl FnOnce(u64) -> SurgicalResult<T>,
    ) -> SurgicalResult<(Vec<u8>, T)> {
        use std::io::Read;
        let mut file = self.open_bounded(path, kind)?;
        let held = before_read(file.len())?;
        let mut bytes = Vec::with_capacity(file.len() as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| SurgicalError::io_error(&e, "Read failed"))?;
        Ok((bytes, held))
    }

    /// Check that no path component is a symlink.
    fn check_symlinks(&self, original: &Path, _canonical: &Path) -> SurgicalResult<()> {
        let mut current = PathBuf::new();
        for component in original.components() {
            current.push(component);
            if current.exists() {
                let meta = std::fs::symlink_metadata(&current).map_err(|e| {
                    SurgicalError::io_error(
                        &e,
                        &format!("Cannot read metadata for '{}'", current.display()),
                    )
                })?;
                if meta.is_symlink() {
                    return Err(SurgicalError::new(
                        ErrorCode::PathDenied,
                        format!(
                            "Path component '{}' is a symbolic link. Symlinks are disabled.",
                            current.display()
                        ),
                        "Set follow_symlinks=true in config, or use the real path.",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn max_file_size(&self) -> u64 {
        self.limits.max_file_size()
    }
}

/// Case-insensitive path prefix check on Windows, case-sensitive elsewhere.
fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    if cfg!(windows) {
        // On Windows, do case-insensitive component comparison
        let path_str = path.to_string_lossy().to_lowercase();
        let prefix_str = prefix.to_string_lossy().to_lowercase();
        // Use path component comparison, not string prefix
        let path_norm = Path::new(&path_str);
        let prefix_norm = Path::new(&prefix_str);
        path_norm.starts_with(prefix_norm)
    } else {
        path.starts_with(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_null_bytes_rejected() {
        // A folder that exists on every system.
        let temp = std::env::temp_dir();
        let guard =
            PathGuard::new(&[temp.to_string_lossy().to_string()], false, 5_000_000).unwrap();
        let bad = temp.join("test\0file.txt");
        assert!(guard.validate(&bad.to_string_lossy()).is_err());
    }

    #[test]
    fn test_valid_path() {
        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().to_string();
        let guard = PathGuard::new(std::slice::from_ref(&temp_str), false, 5_000_000).unwrap();

        // Create a temp file
        let test_file = temp.join("surgicalfs_test_pathguard.txt");
        fs::write(&test_file, "test").unwrap();

        let result = guard.validate(&test_file.to_string_lossy());
        assert!(result.is_ok());

        fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_path_outside_allowlist() {
        let temp = std::env::temp_dir();
        let sub = temp.join("surgicalfs_allowed");
        fs::create_dir_all(&sub).ok();

        let guard = PathGuard::new(&[sub.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // Create file outside allowed dir
        let outside = temp.join("surgicalfs_outside.txt");
        fs::write(&outside, "test").unwrap();

        let result = guard.validate(&outside.to_string_lossy());
        assert!(result.is_err());

        fs::remove_file(&outside).ok();
        fs::remove_dir(&sub).ok();
    }

    #[test]
    fn test_size_check() {
        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().to_string();
        let guard = PathGuard::new(&[temp_str], false, 10).unwrap(); // 10 byte limit

        let test_file = temp.join("surgicalfs_test_size.txt");
        fs::write(&test_file, "this is more than 10 bytes of content").unwrap();

        let result = guard.check_size(&test_file);
        assert!(result.is_err());

        fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_pdf_size_check_override() {
        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().to_string();
        let test_file = temp.join("surgicalfs_test_pdf_size.pdf");
        fs::write(&test_file, "twenty bytes of data").unwrap(); // 20 bytes

        // Unset: the PDF limit falls back to max_file_size.
        let guard = PathGuard::new(std::slice::from_ref(&temp_str), false, 10).unwrap();
        assert!(guard.check_pdf_size(&test_file).is_err());

        // Override above the global limit: PDFs pass, other files still fail.
        let guard = guard.with_max_pdf_file_size(Some(40));
        assert_eq!(guard.check_pdf_size(&test_file).unwrap(), 20);
        assert!(guard.check_size(&test_file).is_err());

        // Override below the file size: rejected, suggestion names the PDF key.
        let guard = PathGuard::new(&[temp_str], false, 1_000)
            .unwrap()
            .with_max_pdf_file_size(Some(10));
        let err = guard.check_pdf_size(&test_file).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert!(err.0.suggestion.contains("max_pdf_file_size"));
        assert!(guard.check_size(&test_file).is_ok());

        fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_image_and_pptx_size_overrides_are_independent() {
        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().to_string();
        let test_file = temp.join("surgicalfs_test_image_pptx_size.bin");
        fs::write(&test_file, "twenty bytes of data").unwrap(); // 20 bytes

        // Unset: both follow max_file_size (10) and reject.
        let guard = PathGuard::new(std::slice::from_ref(&temp_str), false, 10).unwrap();
        assert!(guard.check_image_size(&test_file).is_err());
        assert!(guard.check_pptx_size(&test_file).is_err());

        // Image override alone: images pass, decks and PDFs still fail.
        let guard = guard.with_max_image_file_size(Some(40));
        assert_eq!(guard.check_image_size(&test_file).unwrap(), 20);
        assert!(guard.check_pptx_size(&test_file).is_err());
        assert!(guard.check_pdf_size(&test_file).is_err());
        assert_eq!(guard.effective_image_limit(), 40);

        // The PDF/PPTX builders keep the image override intact.
        let guard = guard.with_max_pdf_file_size(Some(50));
        let guard = guard.with_max_pptx_file_size(Some(60));
        assert!(guard.check_image_size(&test_file).is_ok());
        assert!(guard.check_pdf_size(&test_file).is_ok());
        assert!(guard.check_pptx_size(&test_file).is_ok());
        assert!(guard.check_size(&test_file).is_err());

        // Override below the file size: rejected, and the error names the right key.
        let guard = PathGuard::new(&[temp_str], false, 1_000)
            .unwrap()
            .with_max_image_file_size(Some(10))
            .with_max_pptx_file_size(Some(5));
        let err = guard.check_image_size(&test_file).unwrap_err();
        assert_eq!(err.0.code, ErrorCode::FileTooLarge);
        assert!(err.0.suggestion.contains("max_image_file_size"));
        let err = guard.check_pptx_size(&test_file).unwrap_err();
        assert!(err.0.suggestion.contains("max_pptx_file_size"));
        assert!(guard.check_size(&test_file).is_ok());

        fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_shared_limits_apply_live_to_clones() {
        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().to_string();
        let test_file = temp.join("surgicalfs_test_live_limits.pdf");
        fs::write(&test_file, "twenty bytes of data").unwrap(); // 20 bytes

        let limits = Arc::new(SizeLimits::new(10, None, None, None));
        let guard = PathGuard::new(&[temp_str], false, 1_000)
            .unwrap()
            .with_size_limits(limits.clone());
        let clone = guard.clone();
        assert!(clone.check_size(&test_file).is_err());
        assert!(clone.check_pdf_size(&test_file).is_err()); // follows global

        // A change through the shared handle is seen by every clone immediately.
        limits.set(10, Some(40), None, None);
        assert!(clone.check_size(&test_file).is_err());
        assert!(clone.check_pdf_size(&test_file).is_ok());
        assert_eq!(limits.pdf_override(), Some(40));

        // Image / deck limits are live through the same handle.
        assert!(clone.check_image_size(&test_file).is_err());
        assert!(clone.check_pptx_size(&test_file).is_err());
        limits.set(10, Some(40), Some(40), Some(40));
        assert!(clone.check_image_size(&test_file).is_ok());
        assert!(clone.check_pptx_size(&test_file).is_ok());
        assert_eq!(limits.image_override(), Some(40));
        assert_eq!(limits.pptx_override(), Some(40));

        limits.set(100, None, None, None);
        assert!(guard.check_size(&test_file).is_ok());
        assert_eq!(guard.max_file_size(), 100);
        assert_eq!(limits.pdf_override(), None);
        assert_eq!(limits.effective_pdf_file_size(), 100);
        assert_eq!(limits.image_override(), None);
        assert_eq!(limits.effective_image_file_size(), 100);
        assert_eq!(limits.effective_pptx_file_size(), 100);

        fs::remove_file(&test_file).ok();
    }

    #[test]
    fn test_traversal_basic() {
        // Create a temp subdirectory and allow only that
        let temp = std::env::temp_dir();
        let allowed = temp.join("surgicalfs_traversal_test");
        fs::create_dir_all(&allowed).ok();

        let guard =
            PathGuard::new(&[allowed.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // Attempt to escape via .. traversal (e.g. C:\Users\<user>\AppData\Local\Temp\surgicalfs_traversal_test\..\..\..\..\Windows\System32)
        let traversal_path = allowed
            .join("..")
            .join("..")
            .join("..")
            .join("..")
            .join("Windows")
            .join("System32");
        let result = guard.validate(&traversal_path.to_string_lossy());
        assert!(result.is_err(), "Traversal via .. should be denied");

        fs::remove_dir(&allowed).ok();
    }

    #[test]
    fn test_sibling_directory_bypass() {
        // If allowed is "surgicalfs_allowed_<uniq>", then "surgicalfs_allowed_<uniq>_extra"
        // must be DENIED. This ensures path component comparison, not string prefix matching.
        // Unique names prevent races under parallel test threads (the old fixed names
        // collided ~1/8 at high parallelism).
        let temp = std::env::temp_dir();
        let base = format!(
            "surgicalfs_allowed_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let allowed = temp.join(&base);
        let sibling = temp.join(format!("{base}_extra"));
        fs::create_dir_all(&allowed).ok();
        fs::create_dir_all(&sibling).ok();

        let guard =
            PathGuard::new(&[allowed.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // Create a file inside the sibling directory
        let sibling_file = sibling.join("sneaky.txt");
        fs::write(&sibling_file, "should not be accessible").unwrap();

        let result = guard.validate(&sibling_file.to_string_lossy());
        assert!(
            result.is_err(),
            "Sibling directory with similar prefix should be denied"
        );

        fs::remove_file(&sibling_file).ok();
        fs::remove_dir(&sibling).ok();
        fs::remove_dir(&allowed).ok();
    }

    #[test]
    fn test_null_byte_in_path() {
        let temp = std::env::temp_dir();
        let guard =
            PathGuard::new(&[temp.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        let path_with_null = format!("{}\\foo\0bar.txt", temp.display());
        let result = guard.validate(&path_with_null);
        assert!(result.is_err(), "Path with null byte should be denied");

        // Also check validate_new
        let result_new = guard.validate_new(&path_with_null);
        assert!(
            result_new.is_err(),
            "validate_new with null byte should be denied"
        );
    }

    #[test]
    fn test_empty_path() {
        let temp = std::env::temp_dir();
        let guard =
            PathGuard::new(&[temp.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        let result = guard.validate("");
        assert!(result.is_err(), "Empty path should fail validation");
    }

    #[test]
    fn test_dot_dot_path() {
        let temp = std::env::temp_dir();
        let guard =
            PathGuard::new(&[temp.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        let result = guard.validate("..");
        // ".." resolves to the parent of CWD which is very likely not in the allowlist,
        // or if it somehow is, the test still verifies validate doesn't panic.
        // For most environments, this should be denied.
        assert!(
            result.is_err(),
            "Bare '..' path should be denied (resolves outside allowlist)"
        );
    }

    #[cfg(windows)]
    #[test]
    fn test_case_insensitive_windows() {
        let temp = std::env::temp_dir();
        let allowed = temp.join("SurgicalFS_CaseTest");
        fs::create_dir_all(&allowed).ok();

        let guard =
            PathGuard::new(&[allowed.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // Create a file
        let test_file = allowed.join("TestFile.txt");
        fs::write(&test_file, "case test").unwrap();

        // Access with different casing: lowercase the entire path
        let lower_path = allowed.to_string_lossy().to_lowercase() + "\\testfile.txt";
        let result = guard.validate(&lower_path);
        assert!(
            result.is_ok(),
            "Case-insensitive access should succeed on Windows: {:?}",
            result.err()
        );

        // Access with uppercase
        let upper_path = allowed.to_string_lossy().to_uppercase() + "\\TESTFILE.TXT";
        let result_upper = guard.validate(&upper_path);
        assert!(
            result_upper.is_ok(),
            "Uppercase path should succeed on Windows: {:?}",
            result_upper.err()
        );

        fs::remove_file(&test_file).ok();
        fs::remove_dir(&allowed).ok();
    }

    #[test]
    fn test_validate_new_outside_allowlist() {
        let temp = std::env::temp_dir();
        let allowed = temp.join("surgicalfs_new_allowed");
        let outside = temp.join("surgicalfs_new_outside");
        fs::create_dir_all(&allowed).ok();
        fs::create_dir_all(&outside).ok();

        let guard =
            PathGuard::new(&[allowed.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // Try to create a new file in the outside directory
        let new_file = outside.join("new_file.txt");
        let result = guard.validate_new(&new_file.to_string_lossy());
        assert!(
            result.is_err(),
            "validate_new for path outside allowlist should fail"
        );

        fs::remove_dir(&outside).ok();
        fs::remove_dir(&allowed).ok();
    }

    #[test]
    fn test_validate_new_valid() {
        let temp = std::env::temp_dir();
        let allowed = temp.join("surgicalfs_new_valid");
        fs::create_dir_all(&allowed).ok();

        let guard =
            PathGuard::new(&[allowed.to_string_lossy().to_string()], false, 5_000_000).unwrap();

        // validate_new for a file that doesn't exist yet, inside the allowed directory
        let new_file = allowed.join("brand_new_file.txt");
        // Make sure it doesn't exist
        fs::remove_file(&new_file).ok();

        let result = guard.validate_new(&new_file.to_string_lossy());
        assert!(
            result.is_ok(),
            "validate_new for valid new file path should succeed: {:?}",
            result.err()
        );

        // The returned path should end with the file name
        let validated = result.unwrap();
        assert_eq!(
            validated.file_name().unwrap().to_string_lossy(),
            "brand_new_file.txt"
        );

        fs::remove_dir(&allowed).ok();
    }
}
