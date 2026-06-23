use aho_corasick::AhoCorasick;
use aws_lc_rs::digest;
use base64ct::{Base64, Encoding};
use bytes::{BufMut, Bytes, BytesMut};

/// A high-performance Content Security Policy generator and injector.
#[derive(Debug, Clone)]
pub struct CspManager {
    default_src: &'static str,
    base_uri: &'static str,
    extra_script_src: Vec<String>,
    extra_style_src: Vec<String>,
    img_src: Vec<String>,
    font_src: Vec<String>,
    connect_src: Vec<String>,
    frame_ancestors: Vec<String>,
    form_action: Vec<String>,
    child_src: Vec<String>,
    frame_src: Vec<String>,
    manifest_src: Vec<String>,
    media_src: Vec<String>,
    object_src: Vec<String>,
    worker_src: Vec<String>,
    script_src_elem: Vec<String>,
    script_src_attr: Vec<String>,
    style_src_elem: Vec<String>,
    style_src_attr: Vec<String>,
    sandbox: Vec<String>,
    report_uri: Option<String>,
    report_to: Option<String>,
    block_all_mixed_content: bool,
    require_trusted_types_for: Option<String>,
    trusted_types: Vec<String>,
}

impl Default for CspManager {
    fn default() -> Self {
        Self {
            default_src: "'none'",
            base_uri: "'none'",
            extra_script_src: vec![],
            extra_style_src: vec![],
            img_src: vec!["'self'".to_string()],
            font_src: vec!["'self'".to_string()],
            connect_src: vec!["'self'".to_string()],
            frame_ancestors: vec!["'none'".to_string()],
            form_action: vec!["'self'".to_string()],
            child_src: vec![],
            frame_src: vec![],
            manifest_src: vec![],
            media_src: vec![],
            object_src: vec!["'none'".to_string()],
            worker_src: vec![],
            script_src_elem: vec![],
            script_src_attr: vec![],
            style_src_elem: vec![],
            style_src_attr: vec![],
            sandbox: vec![],
            report_uri: None,
            report_to: None,
            block_all_mixed_content: false,
            require_trusted_types_for: None,
            trusted_types: vec![],
        }
    }
}

impl CspManager {
    /// Creates a new CSP Manager with maximum default strictness.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an allowed script source (e.g., `'self'`, `https://trusted.com`).
    pub fn with_extra_script_src(mut self, src: &str) -> Self { self.extra_script_src.push(src.to_string()); self }
    /// Appends an allowed style source.
    pub fn with_extra_style_src(mut self, src: &str) -> Self { self.extra_style_src.push(src.to_string()); self }
    /// Appends an allowed image source.
    pub fn with_img_src(mut self, src: &str) -> Self { self.img_src.push(src.to_string()); self }
    /// Appends an allowed font source.
    pub fn with_font_src(mut self, src: &str) -> Self { self.font_src.push(src.to_string()); self }
    /// Appends an allowed connect source (AJAX/Fetch/WebSockets).
    pub fn with_connect_src(mut self, src: &str) -> Self { self.connect_src.push(src.to_string()); self }
    /// Appends an allowed frame ancestor (preventing clickjacking).
    pub fn with_frame_ancestors(mut self, src: &str) -> Self { self.frame_ancestors.push(src.to_string()); self }
    /// Appends an allowed form action.
    pub fn with_form_action(mut self, src: &str) -> Self { self.form_action.push(src.to_string()); self }
    /// Appends an allowed child-src (Web Workers and nested browsing contexts).
    pub fn with_child_src(mut self, src: &str) -> Self { self.child_src.push(src.to_string()); self }
    /// Appends an allowed frame-src.
    pub fn with_frame_src(mut self, src: &str) -> Self { self.frame_src.push(src.to_string()); self }
    /// Appends an allowed manifest-src.
    pub fn with_manifest_src(mut self, src: &str) -> Self { self.manifest_src.push(src.to_string()); self }
    /// Appends an allowed media-src.
    pub fn with_media_src(mut self, src: &str) -> Self { self.media_src.push(src.to_string()); self }
    /// Appends an allowed object-src.
    pub fn with_object_src(mut self, src: &str) -> Self { self.object_src.push(src.to_string()); self }
    /// Appends an allowed worker-src.
    pub fn with_worker_src(mut self, src: &str) -> Self { self.worker_src.push(src.to_string()); self }
    /// Appends an allowed script-src-elem.
    pub fn with_script_src_elem(mut self, src: &str) -> Self { self.script_src_elem.push(src.to_string()); self }
    /// Appends an allowed script-src-attr.
    pub fn with_script_src_attr(mut self, src: &str) -> Self { self.script_src_attr.push(src.to_string()); self }
    /// Appends an allowed style-src-elem.
    pub fn with_style_src_elem(mut self, src: &str) -> Self { self.style_src_elem.push(src.to_string()); self }
    /// Appends an allowed style-src-attr.
    pub fn with_style_src_attr(mut self, src: &str) -> Self { self.style_src_attr.push(src.to_string()); self }
    /// Appends a sandbox directive.
    pub fn with_sandbox(mut self, val: &str) -> Self { self.sandbox.push(val.to_string()); self }
    /// Sets the report-uri directive.
    pub fn with_report_uri(mut self, uri: &str) -> Self { self.report_uri = Some(uri.to_string()); self }
    /// Sets the report-to directive.
    pub fn with_report_to(mut self, group: &str) -> Self { self.report_to = Some(group.to_string()); self }
    /// Enables block-all-mixed-content.
    pub fn with_block_all_mixed_content(mut self) -> Self { self.block_all_mixed_content = true; self }
    /// Sets require-trusted-types-for.
    pub fn with_require_trusted_types_for(mut self, val: &str) -> Self { self.require_trusted_types_for = Some(val.to_string()); self }
    /// Appends a trusted-types directive.
    pub fn with_trusted_types(mut self, val: &str) -> Self { self.trusted_types.push(val.to_string()); self }

    fn format_directives(&self, script_src: &[String], style_src: &[String]) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("default-src "); out.push_str(self.default_src); out.push(';');
        
        if !script_src.is_empty() { out.push_str(" script-src "); out.push_str(&script_src.join(" ")); out.push(';'); }
        if !style_src.is_empty() { out.push_str(" style-src "); out.push_str(&style_src.join(" ")); out.push(';'); }
        if !self.img_src.is_empty() { out.push_str(" img-src "); out.push_str(&self.img_src.join(" ")); out.push(';'); }
        if !self.font_src.is_empty() { out.push_str(" font-src "); out.push_str(&self.font_src.join(" ")); out.push(';'); }
        if !self.connect_src.is_empty() { out.push_str(" connect-src "); out.push_str(&self.connect_src.join(" ")); out.push(';'); }
        if !self.frame_ancestors.is_empty() { out.push_str(" frame-ancestors "); out.push_str(&self.frame_ancestors.join(" ")); out.push(';'); }
        if !self.form_action.is_empty() { out.push_str(" form-action "); out.push_str(&self.form_action.join(" ")); out.push(';'); }
        if !self.child_src.is_empty() { out.push_str(" child-src "); out.push_str(&self.child_src.join(" ")); out.push(';'); }
        if !self.frame_src.is_empty() { out.push_str(" frame-src "); out.push_str(&self.frame_src.join(" ")); out.push(';'); }
        if !self.manifest_src.is_empty() { out.push_str(" manifest-src "); out.push_str(&self.manifest_src.join(" ")); out.push(';'); }
        if !self.media_src.is_empty() { out.push_str(" media-src "); out.push_str(&self.media_src.join(" ")); out.push(';'); }
        if !self.object_src.is_empty() { out.push_str(" object-src "); out.push_str(&self.object_src.join(" ")); out.push(';'); }
        if !self.worker_src.is_empty() { out.push_str(" worker-src "); out.push_str(&self.worker_src.join(" ")); out.push(';'); }
        if !self.script_src_elem.is_empty() { out.push_str(" script-src-elem "); out.push_str(&self.script_src_elem.join(" ")); out.push(';'); }
        if !self.script_src_attr.is_empty() { out.push_str(" script-src-attr "); out.push_str(&self.script_src_attr.join(" ")); out.push(';'); }
        if !self.style_src_elem.is_empty() { out.push_str(" style-src-elem "); out.push_str(&self.style_src_elem.join(" ")); out.push(';'); }
        if !self.style_src_attr.is_empty() { out.push_str(" style-src-attr "); out.push_str(&self.style_src_attr.join(" ")); out.push(';'); }
        if !self.sandbox.is_empty() { out.push_str(" sandbox "); out.push_str(&self.sandbox.join(" ")); out.push(';'); }
        if let Some(r) = &self.report_uri { out.push_str(" report-uri "); out.push_str(r); out.push(';'); }
        if let Some(r) = &self.report_to { out.push_str(" report-to "); out.push_str(r); out.push(';'); }
        if self.block_all_mixed_content { out.push_str(" block-all-mixed-content;"); }
        if let Some(r) = &self.require_trusted_types_for { out.push_str(" require-trusted-types-for "); out.push_str(r); out.push(';'); }
        if !self.trusted_types.is_empty() { out.push_str(" trusted-types "); out.push_str(&self.trusted_types.join(" ")); out.push(';'); }

        out.push_str(" base-uri "); out.push_str(self.base_uri); out.push(';');
        out.push_str(" upgrade-insecure-requests;");
        out
    }

    /// Computes a strict CSP header for a static HTML file by finding all inline scripts and styles
    /// and computing their SHA-512 hashes. This requires ZERO mutations to the HTML itself,
    /// enabling maximum performance caching for static assets.
    pub fn compute_static_csp_header(&self, html_bytes: &[u8]) -> String {
        let mut script_hashes = Vec::new();
        let mut style_hashes = Vec::new();

        // High-performance AhoCorasick search for tags
        let script_start_ac = AhoCorasick::new(["<script", "<style"]).expect("valid ac");
        
        let mut cursor = 0;
        while let Some(mat) = script_start_ac.find(&html_bytes[cursor..]) {
            let mut end_tag_idx = cursor + mat.end();
            
            // Find the closing '>' of the opening tag
            while end_tag_idx < html_bytes.len() && html_bytes[end_tag_idx] != b'>' {
                end_tag_idx += 1;
            }
            if end_tag_idx >= html_bytes.len() { break; }
            let content_start = end_tag_idx + 1;

            let is_script = mat.pattern().as_usize() == 0;
            let closing_tag: &[u8] = if is_script { b"</script>" } else { b"</style>" };
            
            // Find the closing tag
            if let Some(close_idx) = html_bytes[content_start..].windows(closing_tag.len()).position(|w| w == closing_tag) {
                let absolute_close = content_start + close_idx;
                let content = &html_bytes[content_start..absolute_close];
                
                // Only hash if there is actually content (ignore `<script src="..."></script>`)
                if !content.iter().all(|b| b.is_ascii_whitespace()) {
                    let d = digest::digest(&digest::SHA512, content);
                    let b64 = Base64::encode_string(d.as_ref());
                    let hash_str = format!("'sha512-{}'", b64);
                    if is_script {
                        script_hashes.push(hash_str);
                    } else {
                        style_hashes.push(hash_str);
                    }
                }
                cursor = absolute_close + closing_tag.len();
            } else {
                cursor = content_start;
            }
        }

        let mut script_src = self.extra_script_src.clone();
        if script_hashes.is_empty() && script_src.is_empty() {
            script_src.push("'none'".to_string());
        } else {
            script_src.extend(script_hashes);
        }

        let mut style_src = self.extra_style_src.clone();
        if style_hashes.is_empty() && style_src.is_empty() {
            style_src.push("'none'".to_string());
        } else {
            style_src.extend(style_hashes);
        }

        self.format_directives(&script_src, &style_src)
    }

    /// Dynamically injects a secure cryptographically random nonce into an HTML body 
    /// for every `<script` and `<style` tag. Returns the mutated HTML bytes and the generated CSP header.
    pub fn inject_dynamic_nonce(&self, html_bytes: &[u8]) -> (Bytes, String) {
        let mut nonce_bytes = [0u8; 16];
        aws_lc_rs::rand::fill(&mut nonce_bytes).expect("rng failed");
        let nonce = Base64::encode_string(&nonce_bytes);

        let ac = AhoCorasick::new(["<script", "<style"]).expect("valid ac");
        
        let mut out = BytesMut::with_capacity(html_bytes.len() + 128);
        let mut last_match = 0;

        for mat in ac.find_iter(html_bytes) {
            out.put_slice(&html_bytes[last_match..mat.end()]);
            // Inject the nonce seamlessly right after the tag declaration starts
            out.put_slice(b" nonce=\"");
            out.put_slice(nonce.as_bytes());
            out.put_slice(b"\"");
            last_match = mat.end();
        }
        out.put_slice(&html_bytes[last_match..]);

        let mut script_src = self.extra_script_src.clone();
        script_src.push(format!("'nonce-{}'", nonce));

        let mut style_src = self.extra_style_src.clone();
        style_src.push(format!("'nonce-{}'", nonce));

        let csp = self.format_directives(&script_src, &style_src);

        (out.freeze(), csp)
    }
}
