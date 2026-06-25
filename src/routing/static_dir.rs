use crate::http::response::{Body, IntoResponse};
use bytes::Bytes;
use hyper::{Response, StatusCode, header::{CONTENT_TYPE, CONTENT_SECURITY_POLICY}};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;

/// Helper function to perform high-speed, zero-DB compile-time optimized extension match.
pub(crate) fn guess_mime_type(path: &Path) -> &'static str {
    let ext = path.extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    
    match ext.as_str() {
        // Web Fundamentals
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "wasm" => "application/wasm",
        "webmanifest" => "application/manifest+json",
        "xml" => "text/xml",
        "txt" => "text/plain",
        "csv" => "text/csv",

        // Images
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" | "svgz" => "image/svg+xml",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "tiff" | "tif" => "image/tiff",

        // Fonts
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",

        // Audio
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "flac" => "audio/flac",

        // Video
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "mpeg" | "mpg" => "video/mpeg",

        // Documents
        "pdf" => "application/pdf",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "rtf" => "application/rtf",

        // Archives & Compressed
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        "bz2" => "application/x-bzip2",
        "7z" => "application/x-7z-compressed",
        "rar" => "application/vnd.rar",

        // Default fallback
        _ => "application/octet-stream",
    }
}

/// A handler for serving static directories and files natively.
/// Provides Axum-like ergonomics with Nginx-like performance.
#[derive(Clone, Debug)]
pub struct ServeDir {
    base_path: PathBuf,
    /// If Some, the directory was preloaded into memory at startup.
    memory_cache: Option<Arc<HashMap<String, StaticAsset>>>,
    /// Path overrides (e.g., "/" -> "index.html")
    overrides: Arc<HashMap<String, String>>,
    /// Optional CSP manager to auto-inject static hashes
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
        Self {
            base_path: path.as_ref().to_path_buf(),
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

    /// Preload the entire directory into memory. This recursively reads all files 
    /// and caches them in memory, providing blazing fast, zero-IO responses.
    /// This is equivalent in performance to `include_bytes!` at compile-time, 
    /// but without ballooning the binary size or requiring proc-macros.
    pub async fn preload(mut self) -> std::io::Result<Self> {
        let mut cache = HashMap::new();
        Self::crawl_dir(&self.base_path, &self.base_path, &mut cache, self.csp_manager.as_ref()).await?;
        self.memory_cache = Some(Arc::new(cache));
        Ok(self)
    }

    /// Add a path override rule.
    /// For example, `fallback_override("/", "index.html")` will serve `index.html` 
    /// when the requested relative path is empty or `/`.
    pub fn fallback_override(mut self, requested_path: &str, file_path: &str) -> Self {
        let mut overrides = Arc::try_unwrap(self.overrides).unwrap_or_else(|arc| (*arc).clone());
        let req_clean = requested_path.trim_start_matches('/');
        let file_clean = file_path.trim_start_matches('/');
        let _ = overrides.insert(req_clean.to_string(), file_clean.to_string());
        self.overrides = Arc::new(overrides);
        self
    }

    async fn crawl_dir(base: &Path, current: &Path, cache: &mut HashMap<String, StaticAsset>, csp_mgr: Option<&crate::security::csp::CspManager>) -> std::io::Result<()> {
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
                let relative = path.strip_prefix(base).expect("prefix matches").to_string_lossy().trim_start_matches('/').to_string();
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
        let mut resolved_path = self.overrides.get(req_clean).map(|s| s.as_str()).unwrap_or(req_clean);
        
        // Normalize empty paths or root to ""
        if resolved_path.is_empty() {
            resolved_path = self.overrides.get("").map(|s| s.as_str()).unwrap_or(resolved_path);
        }

        // Prevent path traversal
        if resolved_path.contains("..") {
            return Err(StatusCode::FORBIDDEN);
        }

        // 1. Serve from memory cache if preloaded
        if let Some(cache) = &self.memory_cache {
            if let Some(asset) = cache.get(resolved_path) {
                let mut resp = Response::new(Body::full(asset.content.clone()));
                *resp.headers_mut() = asset.headers.clone();
                return Ok(resp);
            } else {
                return Err(StatusCode::NOT_FOUND);
            }
        }

        // 2. Serve from disk dynamically
        let full_path = self.base_path.join(resolved_path);
        if !full_path.exists() || !full_path.is_file() {
            return Err(StatusCode::NOT_FOUND);
        }

        match fs::read(&full_path).await {
            Ok(content) => {
                let mime_type = guess_mime_type(&full_path);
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
            Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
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
                let path = req.extensions().get::<crate::routing::extract::PathParams>()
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
