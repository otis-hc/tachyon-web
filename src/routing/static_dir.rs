use crate::http::response::{Body, IntoResponse};
use bytes::Bytes;
use hyper::{Response, StatusCode, header::{CONTENT_TYPE, CONTENT_SECURITY_POLICY}};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;

/// Extension-to-MIME mapping (zero allocation — returns `&'static str`).
pub(crate) fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css"          => "text/css; charset=utf-8",
        "js" | "mjs"   => "application/javascript; charset=utf-8",
        "json"         => "application/json",
        "wasm"         => "application/wasm",
        "webmanifest"  => "application/manifest+json",
        "xml"          => "text/xml; charset=utf-8",
        "txt"          => "text/plain; charset=utf-8",
        "csv"          => "text/csv; charset=utf-8",
        "png"          => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif"          => "image/gif",
        "svg" | "svgz" => "image/svg+xml",
        "ico"          => "image/x-icon",
        "webp"         => "image/webp",
        "avif"         => "image/avif",
        "bmp"          => "image/bmp",
        "woff"         => "font/woff",
        "woff2"        => "font/woff2",
        "ttf"          => "font/ttf",
        "otf"          => "font/otf",
        "mp3"          => "audio/mpeg",
        "mp4" | "m4v"  => "video/mp4",
        "webm"         => "video/webm",
        "pdf"          => "application/pdf",
        "zip"          => "application/zip",
        "gz"           => "application/gzip",
        _              => "application/octet-stream",
    }
}

/// Validates that `candidate` lives inside `base` (path-traversal guard).
fn is_safe_path(base: &Path, candidate: &Path) -> bool {
    candidate.starts_with(base)
}

// ─── StaticAsset ──────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct StaticAsset {
    content: Bytes,
    headers: hyper::HeaderMap,
}

// ─── ServeDir ─────────────────────────────────────────────────────────────────

/// High-performance static file server.
///
/// ## Nginx-like usage
///
/// ```rust,no_run
/// use tachyon_web::{Router, ServeDir};
/// use tachyon_web::security::csp::CspManager;
///
/// # async fn example() -> std::io::Result<()> {
/// // Simple: serve ./public/ at /, index.html as default
/// let router = Router::<()>::new()
///     .serve_static("./public");
///
/// // Advanced: with preloading + CSP auto-hashing
/// let sd = ServeDir::new("./public")
///     .index("index.html")
///     .with_csp(CspManager::new())
///     .preload().await?;
/// let router = Router::<()>::new().serve_dir("/", sd);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ServeDir {
    base_path: PathBuf,
    memory_cache: Option<Arc<HashMap<String, StaticAsset>>>,
    index_file: Option<String>,
    csp_manager: Option<crate::security::csp::CspManager>,
}

impl ServeDir {
    /// Create a `ServeDir` that reads files from disk on every request.
    pub fn new(path: impl AsRef<Path>) -> Self {
        let base = path.as_ref().to_path_buf();
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        Self {
            base_path: base,
            memory_cache: None,
            index_file: None,
            csp_manager: None,
        }
    }

    /// Serve `index_file` (e.g. `"index.html"`) when a directory or root is requested.
    /// This is equivalent to Nginx's `index` directive.
    pub fn index(mut self, file: impl Into<String>) -> Self {
        self.index_file = Some(file.into());
        self
    }

    /// Auto-compute and attach CSP headers to HTML files.
    pub fn with_csp(mut self, csp_manager: crate::security::csp::CspManager) -> Self {
        self.csp_manager = Some(csp_manager);
        self
    }

    /// Preload the entire directory tree into memory.
    ///
    /// After this call, every request is served from `Arc<Bytes>` with **zero disk I/O**.
    /// This is the recommended mode for production use.
    pub async fn preload(mut self) -> std::io::Result<Self> {
        let mut cache = HashMap::new();
        Self::crawl_dir(
            &self.base_path.clone(),
            &self.base_path.clone(),
            &mut cache,
            self.csp_manager.as_ref(),
        ).await?;
        // Also store the index file under the empty string key for root lookups.
        if let Some(ref idx) = self.index_file
            && let Some(asset) = cache.get(idx.as_str()).cloned() {
                let _ = cache.insert(String::new(), asset);
            }
        self.memory_cache = Some(Arc::new(cache));
        Ok(self)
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
                // Smart RAM Caching: Don't load giant files into memory.
                let meta = fs::metadata(&path).await?;
                if meta.len() > 5 * 1024 * 1024 { // 5 MB limit
                    tracing::info!("Skipping preload for large file: {} ({} bytes)", path.display(), meta.len());
                    continue;
                }

                let content = fs::read(&path).await?;
                let relative = path
                    .strip_prefix(base)
                    .expect("prefix always matches during crawl")
                    .to_string_lossy()
                    .trim_start_matches('/')
                    .replace('\\', "/"); // normalize Windows separators

                let mime_type = guess_mime_type(&path);
                let mut headers = hyper::HeaderMap::new();
                let _ = headers.insert(
                    CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static(mime_type),
                );

                if mime_type.starts_with("text/html")
                    && let Some(mgr) = csp_mgr {
                        let csp_str = mgr.compute_static_csp_header(&content);
                        if let Ok(csp_val) = hyper::header::HeaderValue::from_str(&csp_str) {
                            let _ = headers.insert(CONTENT_SECURITY_POLICY, csp_val);
                        }
                    }

                let _ = cache.insert(
                    relative,
                    StaticAsset { content: Bytes::from(content), headers },
                );
            }
        }
        Ok(())
    }

    /// Serve a request for a file at the given `req_path` (relative to the base directory).
    ///
    /// This is the core resolution method. Both preloaded and dynamic modes go through here.
    pub async fn handle_request(&self, req_path: &str) -> Result<Response<Body>, StatusCode> {
        let req_clean = req_path.trim_start_matches('/');

        // ── Security: reject obvious traversal before anything else ──────────
        if req_clean.contains("..") || req_clean.contains('\0') {
            return Err(StatusCode::FORBIDDEN);
        }

        // Resolve index file for empty path (root / directory requests)
        let resolved = if req_clean.is_empty() {
            self.index_file.as_deref().unwrap_or("")
        } else {
            req_clean
        };

        if resolved.is_empty() {
            return Err(StatusCode::NOT_FOUND);
        }

        // ── 1. Preloaded memory cache (zero I/O) ─────────────────────────────
        if let Some(cache) = &self.memory_cache
            && let Some(asset) = cache.get(resolved) {
                let mut resp = Response::new(Body::full(asset.content.clone()));
                *resp.headers_mut() = asset.headers.clone();
                return Ok(resp);
            }
            // If preloaded but missing from cache (e.g. too large), fall through to disk!

        // ── 2. Dynamic disk mode with path-traversal hardening ───────────────
        let candidate = self.base_path.join(resolved);
        let canonical = match fs::canonicalize(&candidate).await {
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

        let meta = match fs::metadata(&canonical).await {
            Ok(m) => m,
            Err(_) => return Err(StatusCode::NOT_FOUND),
        };
        
        if !meta.is_file() {
            return Err(StatusCode::NOT_FOUND);
        }

        match fs::read(&canonical).await {
            Ok(content) => {
                let mime_type = guess_mime_type(&canonical);
                
                let mut csp_val = None;
                if mime_type.starts_with("text/html")
                    && let Some(mgr) = &self.csp_manager {
                        let csp_str = mgr.compute_static_csp_header(&content);
                        if let Ok(val) = hyper::header::HeaderValue::from_str(&csp_str) {
                            csp_val = Some(val);
                        }
                    }

                // ZERO-COPY from Vec<u8> to Bytes
                let mut resp = Response::new(Body::full(Bytes::from(content)));
                let _ = resp.headers_mut().insert(
                    CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static(mime_type),
                );
                
                if let Some(val) = csp_val {
                    let _ = resp.headers_mut().insert(CONTENT_SECURITY_POLICY, val);
                }

                Ok(resp)
            }
            Err(e) => {
                tracing::error!(path = %canonical.display(), error = %e, "Failed to read static file");
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    /// Build a `MethodRouter` from this `ServeDir`.
    ///
    /// The path to serve is taken from the `{path}` or `{*path}` matchit capture.
    /// This is used internally by `Router::serve_static` — you rarely need this directly.
    pub fn into_method_router<S>(self) -> crate::routing::MethodRouter<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        crate::routing::get(move |req: hyper::Request<Bytes>| {
            let this = self.clone();

            async move {
                // By moving `req` into the async block FIRST, we can borrow `&str` 
                // directly from its extensions or URI, achieving zero allocations!
                let path_ext = req.extensions().get::<crate::routing::extract::PathParams>();
                
                let file_path = if let Some(p) = path_ext {
                    if let Some((_, v)) = p.0.iter().find(|(k, _)| k == "path" || k == "*path") {
                        v.as_str()
                    } else {
                        req.uri().path()
                    }
                } else {
                    req.uri().path()
                };

                match this.handle_request(file_path).await {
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

    fn make_temp_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("index.html"), b"<html><script>var x=1;</script></html>").unwrap();
        fs::write(dir.path().join("style.css"), b"body{}").unwrap();
        fs::write(dir.path().join("app.js"), b"console.log(1)").unwrap();
        dir
    }

    #[tokio::test]
    async fn test_serve_existing_file() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        let resp = sd.handle_request("style.css").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct.contains("text/css"), "ct: {ct}");
    }

    #[tokio::test]
    async fn test_not_found() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        assert_eq!(sd.handle_request("missing.txt").await.unwrap_err(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_index_file_on_root_request() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .index("index.html")
            .preload().await.unwrap();
        let resp = sd.handle_request("").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(ct.contains("text/html"), "ct: {ct}");
    }

    #[tokio::test]
    async fn test_path_traversal_dotdot() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        let err = sd.handle_request("../../etc/passwd").await.unwrap_err();
        assert_eq!(err, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_path_traversal_dynamic_mode() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path());
        let err = sd.handle_request("../../../etc/passwd").await.unwrap_err();
        assert!(err == StatusCode::FORBIDDEN || err == StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_null_byte_rejected() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        assert_eq!(sd.handle_request("style\x00.css").await.unwrap_err(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_html_has_csp_header() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload().await.unwrap();
        let resp = sd.handle_request("index.html").await.unwrap();
        assert!(resp.headers().contains_key(CONTENT_SECURITY_POLICY));
    }

    #[tokio::test]
    async fn test_non_html_no_csp() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload().await.unwrap();
        let resp = sd.handle_request("style.css").await.unwrap();
        assert!(!resp.headers().contains_key(CONTENT_SECURITY_POLICY));
    }
}
