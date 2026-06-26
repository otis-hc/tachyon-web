use crate::http::response::{Body, IntoResponse};
use bytes::Bytes;
use hyper::{Response, StatusCode, header::{CONTENT_TYPE, CONTENT_SECURITY_POLICY}};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;

/// Helper function to perform high-speed, zero-DB extension-to-MIME mapping.
pub(crate) fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        // Web Fundamentals
        "html" | "htm" => "text/html; charset=utf-8",
        "css"          => "text/css; charset=utf-8",
        "js" | "mjs"   => "application/javascript; charset=utf-8",
        "json"         => "application/json",
        "wasm"         => "application/wasm",
        "webmanifest"  => "application/manifest+json",
        "xml"          => "text/xml; charset=utf-8",
        "txt"          => "text/plain; charset=utf-8",
        "csv"          => "text/csv; charset=utf-8",

        // Images
        "png"           => "image/png",
        "jpg" | "jpeg"  => "image/jpeg",
        "gif"           => "image/gif",
        "svg" | "svgz"  => "image/svg+xml",
        "ico"           => "image/x-icon",
        "webp"          => "image/webp",
        "avif"          => "image/avif",
        "bmp"           => "image/bmp",
        "tiff" | "tif"  => "image/tiff",

        // Fonts
        "woff"  => "font/woff",
        "woff2" => "font/woff2",
        "ttf"   => "font/ttf",
        "otf"   => "font/otf",
        "eot"   => "application/vnd.ms-fontobject",

        // Audio
        "mp3"          => "audio/mpeg",
        "wav"          => "audio/wav",
        "ogg" | "oga"  => "audio/ogg",
        "m4a"          => "audio/mp4",
        "aac"          => "audio/aac",
        "flac"         => "audio/flac",

        // Video
        "mp4" | "m4v"   => "video/mp4",
        "webm"          => "video/webm",
        "ogv"           => "video/ogg",
        "avi"           => "video/x-msvideo",
        "mov"           => "video/quicktime",
        "mpeg" | "mpg"  => "video/mpeg",

        // Documents
        "pdf"  => "application/pdf",
        "doc"  => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls"  => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt"  => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "rtf"  => "application/rtf",

        // Archives & Compressed
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz"  => "application/gzip",
        "bz2" => "application/x-bzip2",
        "7z"  => "application/x-7z-compressed",
        "rar" => "application/vnd.rar",

        _ => "application/octet-stream",
    }
}

/// Validates that a resolved path does not escape the base directory.
///
/// This is the authoritative path-traversal check. It works on the canonical
/// `Path` type *after* joining so it handles:
/// - `../` sequences
/// - URL-encoded variants (`%2e%2e`) — already decoded by the OS path layer
/// - Null bytes (rejected by `std::path` before we get here)
///
/// Returns `true` if the path is safe (i.e. starts with `base`).
fn is_safe_path(base: &Path, candidate: &Path) -> bool {
    // `starts_with` on `Path` compares component-by-component, so
    // `/safe/dir` does NOT match `/safe/dirtraversal`.
    candidate.starts_with(base)
}

/// A handler for serving static directories and files natively.
///
/// Provides Axum-like ergonomics with Nginx-like performance.
#[derive(Clone, Debug)]
pub struct ServeDir {
    base_path: PathBuf,
    /// If `Some`, the directory was preloaded into memory at startup.
    memory_cache: Option<Arc<HashMap<String, StaticAsset>>>,
    /// Path overrides (e.g., `""` → `"index.html"`)
    overrides: Arc<HashMap<String, String>>,
    /// Optional CSP manager to auto-inject static hashes.
    csp_manager: Option<crate::security::csp::CspManager>,
}

#[derive(Clone, Debug)]
struct StaticAsset {
    content: Bytes,
    headers: hyper::HeaderMap,
}

impl ServeDir {
    /// Create a new `ServeDir` that reads from disk at runtime.
    pub fn new(path: impl AsRef<Path>) -> Self {
        let base = path.as_ref().to_path_buf();
        // Resolve symlinks / `..` at construction time so we have a stable base.
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        Self {
            base_path: base,
            memory_cache: None,
            overrides: Arc::new(HashMap::new()),
            csp_manager: None,
        }
    }

    /// Enable auto-CSP static hashing for HTML files.
    pub fn with_csp(mut self, csp_manager: crate::security::csp::CspManager) -> Self {
        self.csp_manager = Some(csp_manager);
        self
    }

    /// Preload the entire directory into memory.
    ///
    /// Recursively reads all files and caches them, providing blazing fast,
    /// zero-I/O responses — without inflating the binary like `include_bytes!` would.
    pub async fn preload(mut self) -> std::io::Result<Self> {
        let mut cache = HashMap::new();
        Self::crawl_dir(&self.base_path, &self.base_path, &mut cache, self.csp_manager.as_ref()).await?;
        self.memory_cache = Some(Arc::new(cache));
        Ok(self)
    }

    /// Add a path override rule.
    ///
    /// For example, `fallback_override("/", "index.html")` serves `index.html`
    /// when the requested relative path is empty or `/`.
    pub fn fallback_override(mut self, requested_path: &str, file_path: &str) -> Self {
        let mut overrides = Arc::try_unwrap(self.overrides)
            .unwrap_or_else(|arc| (*arc).clone());
        let req_clean = requested_path.trim_start_matches('/');
        let file_clean = file_path.trim_start_matches('/');
        let _ = overrides.insert(req_clean.to_string(), file_clean.to_string());
        self.overrides = Arc::new(overrides);
        self
    }

    async fn crawl_dir(
        base: &Path,
        current: &Path,
        cache: &mut HashMap<String, StaticAsset>,
        csp_mgr: Option<&crate::security::csp::CspManager>,
    ) -> std::io::Result<()> {
        if !current.exists() {
            return Ok(());
        }
        let mut entries = fs::read_dir(current).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.is_dir() {
                Box::pin(Self::crawl_dir(base, &path, cache, csp_mgr)).await?;
            } else {
                let content = fs::read(&path).await?;
                let relative = path
                    .strip_prefix(base)
                    .expect("prefix matches")
                    .to_string_lossy()
                    .trim_start_matches('/')
                    .to_string();
                let mime_type = guess_mime_type(&path);

                let mut headers = hyper::HeaderMap::new();
                let mime_val = hyper::header::HeaderValue::from_static(mime_type);
                let _ = headers.insert(CONTENT_TYPE, mime_val);

                if mime_type.starts_with("text/html") {
                    if let Some(mgr) = csp_mgr {
                        let csp_val_str = mgr.compute_static_csp_header(&content);
                        if let Ok(csp_val) = hyper::header::HeaderValue::from_str(&csp_val_str) {
                            let _ = headers.insert(CONTENT_SECURITY_POLICY, csp_val);
                        }
                    }
                }

                let _ = cache.insert(relative, StaticAsset { content: Bytes::from(content), headers });
            }
        }
        Ok(())
    }

    /// The core resolution logic for serving a static file.
    pub async fn handle_request(&self, req_path: &str) -> Result<Response<Body>, StatusCode> {
        let req_clean = req_path.trim_start_matches('/');

        // Resolve overrides
        let resolved = self.overrides
            .get(req_clean)
            .map(|s| s.as_str())
            .unwrap_or(req_clean);
        let resolved = if resolved.is_empty() {
            self.overrides.get("").map(|s| s.as_str()).unwrap_or(resolved)
        } else {
            resolved
        };

        // ── Security: reject path traversal attempts ──────────────────────────
        // We check BEFORE joining to catch obvious cases.
        // The `is_safe_path` check after joining catches everything else.
        if resolved.contains("..") || resolved.contains('\0') {
            return Err(StatusCode::FORBIDDEN);
        }

        // 1. Serve from memory cache if preloaded
        if let Some(cache) = &self.memory_cache {
            return match cache.get(resolved) {
                Some(asset) => {
                    let mut resp = Response::new(Body::full(asset.content.clone()));
                    *resp.headers_mut() = asset.headers.clone();
                    Ok(resp)
                }
                None => Err(StatusCode::NOT_FOUND),
            };
        }

        // 2. Serve from disk dynamically (with path-traversal hardening)
        let candidate = self.base_path.join(resolved);
        // Canonicalize resolves symlinks and `..` components.
        let canonical = match std::fs::canonicalize(&candidate) {
            Ok(c) => c,
            Err(_) => return Err(StatusCode::NOT_FOUND),
        };

        if !is_safe_path(&self.base_path, &canonical) {
            tracing::warn!(
                path = %canonical.display(),
                base = %self.base_path.display(),
                "Rejected path traversal attempt"
            );
            return Err(StatusCode::FORBIDDEN);
        }

        if !canonical.is_file() {
            return Err(StatusCode::NOT_FOUND);
        }

        match fs::read(&canonical).await {
            Ok(content) => {
                let mime_type = guess_mime_type(&canonical);
                let mut resp = Response::new(Body::full(Bytes::from(content.clone())));

                let mime_val = hyper::header::HeaderValue::from_static(mime_type);
                let _ = resp.headers_mut().insert(CONTENT_TYPE, mime_val);

                if mime_type.starts_with("text/html") {
                    if let Some(mgr) = &self.csp_manager {
                        let csp_val_str = mgr.compute_static_csp_header(&content);
                        if let Ok(csp_val) = hyper::header::HeaderValue::from_str(&csp_val_str) {
                            let _ = resp.headers_mut().insert(CONTENT_SECURITY_POLICY, csp_val);
                        }
                    }
                }

                Ok(resp)
            }
            Err(e) => {
                tracing::error!(path = %canonical.display(), error = %e, "Failed to read static file");
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    /// Convert this `ServeDir` into a `MethodRouter` that can be added to the `Router`.
    pub fn into_method_router<S>(self) -> crate::routing::MethodRouter<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        crate::routing::get(move |req: hyper::Request<Bytes>| {
            let this = self.clone();
            async move {
                let path = req
                    .extensions()
                    .get::<crate::routing::extract::PathParams>()
                    .and_then(|p| p.0.iter().find(|(k, _)| k == "path").map(|(_, v)| v.as_str()))
                    .unwrap_or_else(|| req.uri().path());

                let clean_path = path.trim_start_matches('/');

                match this.handle_request(clean_path).await {
                    Ok(resp) => resp,
                    Err(status) => status.into_response(),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_temp_dir_with_files() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("index.html"), b"<html><head><script>var x=1;</script></head></html>").expect("write");
        fs::write(dir.path().join("style.css"), b"body{}").expect("write");
        fs::write(dir.path().join("app.js"), b"console.log(1)").expect("write");
        dir
    }

    #[tokio::test]
    async fn test_serve_existing_file() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path()).preload().await.expect("preload");
        let resp = sd.handle_request("style.css").await.expect("ok");
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct.contains("text/css"), "content-type: {ct}");
    }

    #[tokio::test]
    async fn test_not_found() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path()).preload().await.expect("preload");
        let err = sd.handle_request("doesnotexist.txt").await.expect_err("should 404");
        assert_eq!(err, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_path_traversal_dotdot() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path()).preload().await.expect("preload");
        let err = sd.handle_request("../../etc/passwd").await.expect_err("should 403");
        assert_eq!(err, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_path_traversal_encoded_blocked_by_preload() {
        // In preload mode we only serve from the in-memory HashMap keyed by
        // canonical relative paths, so encoded traversal attempts simply
        // won't find a matching key and get 404.
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path()).preload().await.expect("preload");
        // Simulate a decoded-but-traversal path that would have come via URL decode
        let err = sd.handle_request("subdir/../../../etc/passwd").await.expect_err("blocked");
        // In preload mode, dotdot is caught before hash lookup → 403
        assert!(err == StatusCode::FORBIDDEN || err == StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_path_traversal_dynamic_mode() {
        let dir = make_temp_dir_with_files();
        // Dynamic mode (no preload) → canonicalize-based check
        let sd = ServeDir::new(dir.path());
        let err = sd.handle_request("../../../etc/passwd").await.expect_err("blocked");
        // Dotdot is caught early → 403 or canonicalize fails → 404
        assert!(err == StatusCode::FORBIDDEN || err == StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_fallback_override() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path())
            .fallback_override("/", "index.html")
            .preload()
            .await
            .expect("preload");
        let resp = sd.handle_request("").await.expect("ok");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_html_has_csp_header() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload()
            .await
            .expect("preload");
        let resp = sd.handle_request("index.html").await.expect("ok");
        assert!(resp.headers().contains_key(CONTENT_SECURITY_POLICY),
            "HTML responses must carry CSP header");
    }

    #[tokio::test]
    async fn test_non_html_no_csp_header() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload()
            .await
            .expect("preload");
        let resp = sd.handle_request("style.css").await.expect("ok");
        assert!(!resp.headers().contains_key(CONTENT_SECURITY_POLICY),
            "Non-HTML responses must NOT carry CSP header");
    }

    #[tokio::test]
    async fn test_null_byte_rejected() {
        let dir = make_temp_dir_with_files();
        let sd = ServeDir::new(dir.path()).preload().await.expect("preload");
        let err = sd.handle_request("style\x00.css").await.expect_err("null byte");
        assert_eq!(err, StatusCode::FORBIDDEN);
    }
}
