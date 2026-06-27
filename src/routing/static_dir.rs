use crate::http::response::{Body, IntoResponse};
use bytes::Bytes;
use hyper::{
    Response, StatusCode,
    header::CONTENT_TYPE,
};
#[cfg(feature = "csp")]
use hyper::header::CONTENT_SECURITY_POLICY;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;

pub(crate) fn guess_mime_type(path: &Path) -> &'static str {
    let ext = match path.extension().and_then(|s| s.to_str()) {
        Some(e) => e,
        None => return "application/octet-stream",
    };

    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "application/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("webmanifest") {
        "application/manifest+json"
    } else if ext.eq_ignore_ascii_case("xml") {
        "text/xml; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("csv") {
        "text/csv; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("gif") {
        "image/gif"
    } else if ext.eq_ignore_ascii_case("svg") || ext.eq_ignore_ascii_case("svgz") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("ico") {
        "image/x-icon"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("avif") {
        "image/avif"
    } else if ext.eq_ignore_ascii_case("bmp") {
        "image/bmp"
    } else if ext.eq_ignore_ascii_case("woff") {
        "font/woff"
    } else if ext.eq_ignore_ascii_case("woff2") {
        "font/woff2"
    } else if ext.eq_ignore_ascii_case("ttf") {
        "font/ttf"
    } else if ext.eq_ignore_ascii_case("otf") {
        "font/otf"
    } else if ext.eq_ignore_ascii_case("mp3") {
        "audio/mpeg"
    } else if ext.eq_ignore_ascii_case("mp4") || ext.eq_ignore_ascii_case("m4v") {
        "video/mp4"
    } else if ext.eq_ignore_ascii_case("webm") {
        "video/webm"
    } else if ext.eq_ignore_ascii_case("pdf") {
        "application/pdf"
    } else if ext.eq_ignore_ascii_case("zip") {
        "application/zip"
    } else if ext.eq_ignore_ascii_case("gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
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
/// ```rust,ignore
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
    #[cfg(feature = "csp")]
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
            #[cfg(feature = "csp")]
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
    #[cfg(feature = "csp")]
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
            #[cfg(feature = "csp")]
            self.csp_manager.as_ref(),
        )
        .await?;
        // Also store the index file under the empty string key for root lookups.
        if let Some(ref idx) = self.index_file
            && let Some(asset) = cache.get(idx.as_str()).cloned()
        {
            let _ = cache.insert(String::new(), asset);
        }
        self.memory_cache = Some(Arc::new(cache));
        Ok(self)
    }

    async fn crawl_dir(
        base: &Path,
        current: &Path,
        cache: &mut HashMap<String, StaticAsset>,
        #[cfg(feature = "csp")]
        csp_mgr: Option<&crate::security::csp::CspManager>,
    ) -> std::io::Result<()> {
        if !current.exists() {
            return Ok(());
        }
        let mut entries = fs::read_dir(current).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.is_dir() {
                #[cfg(feature = "csp")]
                Box::pin(Self::crawl_dir(base, &path, cache, csp_mgr)).await?;
                #[cfg(not(feature = "csp"))]
                Box::pin(Self::crawl_dir(base, &path, cache)).await?;
            } else {
                // Smart RAM Caching: Don't load giant files into memory.
                let meta = fs::metadata(&path).await?;
                if meta.len() > 5 * 1024 * 1024 {
                    // 5 MB limit
                    tracing::info!(
                        "Skipping preload for large file: {} ({} bytes)",
                        path.display(),
                        meta.len()
                    );
                    continue;
                }

                let content = fs::read(&path).await?;
                let relative = match path.strip_prefix(base) {
                    Ok(rel) => rel
                        .to_string_lossy()
                        .trim_start_matches('/')
                        .replace('\\', "/"),
                    Err(_) => continue,
                };

                let mime_type = guess_mime_type(&path);
                let mut headers = hyper::HeaderMap::new();
                let _ = headers.insert(
                    CONTENT_TYPE,
                    hyper::header::HeaderValue::from_static(mime_type),
                );

                #[cfg(feature = "csp")]
                if mime_type.starts_with("text/html")
                    && let Some(mgr) = csp_mgr
                {
                    let csp_str = mgr.compute_static_csp_header(&content);
                    if let Ok(csp_val) = hyper::header::HeaderValue::from_str(&csp_str) {
                        let _ = headers.insert(CONTENT_SECURITY_POLICY, csp_val);
                    }
                }

                let _ = cache.insert(
                    relative,
                    StaticAsset {
                        content: Bytes::from(content),
                        headers,
                    },
                );
            }
        }
        Ok(())
    }

    /// Serve a request for a file at the given `req_path` (relative to the base directory).
    ///
    /// This is the core resolution method. Both preloaded and dynamic modes go through here.
    pub async fn handle_request(&self, req_path: &str) -> Result<Response<Body>, StatusCode> {
        let decoded = match crate::routing::percent_decode(req_path) {
            Some(d) => d,
            None => return Err(StatusCode::BAD_REQUEST),
        };
        let req_clean = decoded.trim_start_matches('/');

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
            && let Some(asset) = cache.get(resolved)
        {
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

                #[cfg(feature = "csp")]
                let mut csp_val = None;
                #[cfg(feature = "csp")]
                if mime_type.starts_with("text/html")
                    && let Some(mgr) = &self.csp_manager
                {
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

                #[cfg(feature = "csp")]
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
                let path_ext = req
                    .extensions()
                    .get::<crate::routing::extract::PathParams>();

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
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::fs;

    fn make_temp_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("index.html"),
            b"<html><script>var x=1;</script></html>",
        )
        .unwrap();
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
        assert_eq!(
            sd.handle_request("missing.txt").await.unwrap_err(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn test_index_file_on_root_request() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .index("index.html")
            .preload()
            .await
            .unwrap();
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
        assert_eq!(
            sd.handle_request("style\x00.css").await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    #[cfg(feature = "csp")]
    async fn test_html_has_csp_header() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload()
            .await
            .unwrap();
        let resp = sd.handle_request("index.html").await.unwrap();
        assert!(resp.headers().contains_key(CONTENT_SECURITY_POLICY));
    }

    #[tokio::test]
    #[cfg(feature = "csp")]
    async fn test_non_html_no_csp() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path())
            .with_csp(crate::security::csp::CspManager::new())
            .preload()
            .await
            .unwrap();
        let resp = sd.handle_request("style.css").await.unwrap();
        assert!(!resp.headers().contains_key(CONTENT_SECURITY_POLICY));
    }

    #[test]
    fn test_guess_mime_types() {
        let cases = [
            ("index.html", "text/html; charset=utf-8"),
            ("style.css", "text/css; charset=utf-8"),
            ("app.js", "application/javascript; charset=utf-8"),
            ("data.json", "application/json"),
            ("file.wasm", "application/wasm"),
            ("manifest.webmanifest", "application/manifest+json"),
            ("feed.xml", "text/xml; charset=utf-8"),
            ("doc.txt", "text/plain; charset=utf-8"),
            ("sheet.csv", "text/csv; charset=utf-8"),
            ("img.png", "image/png"),
            ("pic.jpg", "image/jpeg"),
            ("anim.gif", "image/gif"),
            ("vector.svg", "image/svg+xml"),
            ("fav.ico", "image/x-icon"),
            ("pic.webp", "image/webp"),
            ("pic.avif", "image/avif"),
            ("pic.bmp", "image/bmp"),
            ("font.woff", "font/woff"),
            ("font.woff2", "font/woff2"),
            ("font.ttf", "font/ttf"),
            ("font.otf", "font/otf"),
            ("audio.mp3", "audio/mpeg"),
            ("video.mp4", "video/mp4"),
            ("video.webm", "video/webm"),
            ("doc.pdf", "application/pdf"),
            ("archive.zip", "application/zip"),
            ("archive.gz", "application/gzip"),
            ("no_ext", "application/octet-stream"),
            ("file.unknown", "application/octet-stream"),
        ];

        for (filename, expected) in cases {
            let path = Path::new(filename);
            assert_eq!(guess_mime_type(path), expected, "failed on {}", filename);
        }
    }

    #[test]
    fn test_is_safe_path() {
        let base = Path::new("/var/www");
        let safe = Path::new("/var/www/index.html");
        let unsafe_path = Path::new("/var/etc/passwd");
        assert!(is_safe_path(base, safe));
        assert!(!is_safe_path(base, unsafe_path));
    }

    #[tokio::test]
    async fn test_crawl_dir_edge_cases() {
        let dir = tempfile::tempdir().unwrap();
        // Crawl non-existent path
        let mut cache = HashMap::new();
        #[cfg(feature = "csp")]
        let res =
            ServeDir::crawl_dir(dir.path(), &dir.path().join("missing"), &mut cache, None).await;
        #[cfg(not(feature = "csp"))]
        let res =
            ServeDir::crawl_dir(dir.path(), &dir.path().join("missing"), &mut cache).await;
        assert!(res.is_ok());

        // Crawl large file (> 5MB)
        let large_path = dir.path().join("large.txt");
        let large_content = vec![0u8; 6 * 1024 * 1024]; // 6MB
        fs::write(&large_path, large_content).unwrap();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        // Large file should not be preloaded in cache
        assert!(sd.memory_cache.as_ref().unwrap().get("large.txt").is_none());

        // Dynamic serving of large file should succeed
        let resp = sd.handle_request("large.txt").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_handle_request_edge_cases() {
        let dir = make_temp_dir();
        // Dynamic mode
        let sd_dyn = ServeDir::new(dir.path());
        let resp = sd_dyn.handle_request("style.css").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Invalid percent encoding
        assert_eq!(
            sd_dyn.handle_request("style%x.css").await.unwrap_err(),
            StatusCode::BAD_REQUEST
        );

        // Empty path and empty index
        let sd_no_index = ServeDir::new(dir.path());
        assert_eq!(
            sd_no_index.handle_request("").await.unwrap_err(),
            StatusCode::NOT_FOUND
        );

        // Canonicalization failure
        assert_eq!(
            sd_dyn.handle_request("nonexistent.txt").await.unwrap_err(),
            StatusCode::NOT_FOUND
        );

        // Safe path rejected
        // Let's pass a path that traverses out, but bypasses basic check check if possible?
        // Actually canonicalize will fail on nonexistent path, so we can't easily traverse out to a real file unless we target one.
        // But canonicalize of "/etc/passwd" might succeed if it exists.
        let sd_traversal = ServeDir::new(dir.path());
        // Requesting a path that goes outside the directory structure
        let res = sd_traversal
            .handle_request("../../../../../../../../../etc/passwd")
            .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_into_method_router_fallback() {
        let dir = make_temp_dir();
        let sd = ServeDir::new(dir.path()).preload().await.unwrap();
        let router = sd.into_method_router::<()>();
        // 1. Without extension, fallback to URI path
        let req = hyper::Request::builder()
            .method("GET")
            .uri("/style.css")
            .body(Bytes::new())
            .unwrap();
        let h = router.handlers[super::super::IDX_GET].as_ref().unwrap();
        let resp = h(req, Arc::new(())).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
