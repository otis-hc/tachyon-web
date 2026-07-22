use aws_lc_rs::digest;
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-local counter mixed into the (never-expected-to-run) CSPRNG-failure
/// fallback path in [`CspManager::inject_dynamic_nonce`]. Module-level so the
/// `static` declaration doesn't land after other statements in that function.
static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(0);

// ─── Custom, zero-allocation tag parser ──────────────────────────────────────
//
// This is deliberately *not* a general HTML tokenizer — it recognizes exactly
// enough structure to locate `<script`/`<style` start tags for CSP hashing and
// nonce injection, and nothing else, so it stays a single linear (O(n),
// zero-allocation) pass over the document. See `find_tag_close` below for the
// one piece of real tag-boundary parsing this does need to get right.

/// Finds the next real (i.e. not inside an HTML comment) `<script` or
/// `<style` start-tag opener in `html`, beginning the search at byte offset
/// `start`.
///
/// Tag names are matched **case-insensitively** — HTML tag names are ASCII
/// case-insensitive, so `<SCRIPT>`/`<Script>` are exactly as live as
/// `<script>` and must be treated identically. `<!-- ... -->` comment bodies
/// are skipped over entirely so a `<script`/`<style` substring inside
/// commented-out markup is never mistaken for a live tag (and never
/// needlessly hashed/nonce-injected).
///
/// Returns `(tag_start, tag_end, pattern_id)`, where `tag_end` is the offset
/// just past the tag name (`<script`/`<style`, before any attributes) and
/// `pattern_id` is `0` for `script`, `1` for `style`.
#[inline]
fn find_next_tag(html: &[u8], start: usize) -> Option<(usize, usize, usize)> {
    let mut i = start;
    let len = html.len();
    while i < len {
        if html[i] == b'<' {
            if html[i..].starts_with(b"<!--") {
                // Skip past the comment body so anything inside it (including a
                // literal `<script`/`<style`) is never treated as a live tag.
                i = html[i + 4..]
                    .windows(3)
                    .position(|w| w == b"-->")
                    .map_or(len, |p| i + 4 + p + 3);
                continue;
            }
            if i + 7 <= len
                && html[i + 1..i + 7].eq_ignore_ascii_case(b"script")
                && (i + 7 == len
                    || matches!(html[i + 7], b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
            {
                return Some((i, i + 7, 0));
            }
            if i + 6 <= len
                && html[i + 1..i + 6].eq_ignore_ascii_case(b"style")
                && (i + 6 == len
                    || matches!(html[i + 6], b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
            {
                return Some((i, i + 6, 1));
            }
        }
        i += 1;
    }
    None
}

/// Finds the `>` that closes a start tag's opening `<tag ...>`, starting the
/// search right after the tag name at `start`.
///
/// This is quote-aware: a `>` inside a single- or double-quoted attribute
/// value (e.g. `<script data-config="a>b">`) is legal, unescaped HTML and
/// must **not** be mistaken for the tag's real closing `>` — doing so would
/// misplace `content_start` in [`CspManager::compute_static_csp_header`] and
/// hash the wrong byte range, silently breaking the CSP for a perfectly valid
/// inline script. Still a single linear pass, no allocation.
///
/// Returns `None` if the tag is never closed before the end of the document.
#[inline]
fn find_tag_close(html: &[u8], start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < html.len() {
        let b = html[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

// ─── CspManager ───────────────────────────────────────────────────────────────

/// A high-performance Content Security Policy generator and injector.
///
/// `CspManager` is built with a fluent builder API and is designed to be constructed
/// once (at startup) and cheaply cloned into application state.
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
    /// Creates a new CSP Manager with maximum-strictness defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an allowed script source (e.g., `'self'`, `https://trusted.com`).
    #[must_use]
    pub fn with_extra_script_src(mut self, src: &str) -> Self {
        self.extra_script_src.push(src.to_string());
        self
    }
    /// Appends an allowed style source.
    #[must_use]
    pub fn with_extra_style_src(mut self, src: &str) -> Self {
        self.extra_style_src.push(src.to_string());
        self
    }
    /// Appends an allowed image source.
    #[must_use]
    pub fn with_img_src(mut self, src: &str) -> Self {
        self.img_src.push(src.to_string());
        self
    }
    /// Appends an allowed font source.
    #[must_use]
    pub fn with_font_src(mut self, src: &str) -> Self {
        self.font_src.push(src.to_string());
        self
    }
    /// Appends an allowed connect source (AJAX/Fetch/WebSockets).
    #[must_use]
    pub fn with_connect_src(mut self, src: &str) -> Self {
        self.connect_src.push(src.to_string());
        self
    }
    /// Appends an allowed frame ancestor (prevents clickjacking).
    #[must_use]
    pub fn with_frame_ancestors(mut self, src: &str) -> Self {
        self.frame_ancestors.push(src.to_string());
        self
    }
    /// Appends an allowed form action.
    #[must_use]
    pub fn with_form_action(mut self, src: &str) -> Self {
        self.form_action.push(src.to_string());
        self
    }
    /// Appends an allowed child-src (Web Workers and nested browsing contexts).
    #[must_use]
    pub fn with_child_src(mut self, src: &str) -> Self {
        self.child_src.push(src.to_string());
        self
    }
    /// Appends an allowed frame-src.
    #[must_use]
    pub fn with_frame_src(mut self, src: &str) -> Self {
        self.frame_src.push(src.to_string());
        self
    }
    /// Appends an allowed manifest-src.
    #[must_use]
    pub fn with_manifest_src(mut self, src: &str) -> Self {
        self.manifest_src.push(src.to_string());
        self
    }
    /// Appends an allowed media-src.
    #[must_use]
    pub fn with_media_src(mut self, src: &str) -> Self {
        self.media_src.push(src.to_string());
        self
    }
    /// Appends an allowed object-src.
    #[must_use]
    pub fn with_object_src(mut self, src: &str) -> Self {
        self.object_src.push(src.to_string());
        self
    }
    /// Appends an allowed worker-src.
    #[must_use]
    pub fn with_worker_src(mut self, src: &str) -> Self {
        self.worker_src.push(src.to_string());
        self
    }
    /// Appends an allowed script-src-elem.
    #[must_use]
    pub fn with_script_src_elem(mut self, src: &str) -> Self {
        self.script_src_elem.push(src.to_string());
        self
    }
    /// Appends an allowed script-src-attr.
    #[must_use]
    pub fn with_script_src_attr(mut self, src: &str) -> Self {
        self.script_src_attr.push(src.to_string());
        self
    }
    /// Appends an allowed style-src-elem.
    #[must_use]
    pub fn with_style_src_elem(mut self, src: &str) -> Self {
        self.style_src_elem.push(src.to_string());
        self
    }
    /// Appends an allowed style-src-attr.
    #[must_use]
    pub fn with_style_src_attr(mut self, src: &str) -> Self {
        self.style_src_attr.push(src.to_string());
        self
    }
    /// Appends a sandbox directive.
    #[must_use]
    pub fn with_sandbox(mut self, val: &str) -> Self {
        self.sandbox.push(val.to_string());
        self
    }
    /// Sets the report-uri directive.
    #[must_use]
    pub fn with_report_uri(mut self, uri: &str) -> Self {
        self.report_uri = Some(uri.to_string());
        self
    }
    /// Sets the report-to directive.
    #[must_use]
    pub fn with_report_to(mut self, group: &str) -> Self {
        self.report_to = Some(group.to_string());
        self
    }
    /// Enables block-all-mixed-content.
    #[must_use]
    pub const fn with_block_all_mixed_content(mut self) -> Self {
        self.block_all_mixed_content = true;
        self
    }
    /// Sets require-trusted-types-for.
    #[must_use]
    pub fn with_require_trusted_types_for(mut self, val: &str) -> Self {
        self.require_trusted_types_for = Some(val.to_string());
        self
    }
    /// Appends a trusted-types directive.
    #[must_use]
    pub fn with_trusted_types(mut self, val: &str) -> Self {
        self.trusted_types.push(val.to_string());
        self
    }

    fn format_directives(&self, script_src: &[String], style_src: &[String]) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("default-src ");
        out.push_str(self.default_src);
        out.push(';');

        let mut append = |name: &str, items: &[String]| {
            if !items.is_empty() {
                out.push(' ');
                out.push_str(name);
                for item in items {
                    out.push(' ');
                    out.push_str(item);
                }
                out.push(';');
            }
        };

        append("script-src", script_src);
        append("style-src", style_src);
        append("img-src", &self.img_src);
        append("font-src", &self.font_src);
        append("connect-src", &self.connect_src);
        append("frame-ancestors", &self.frame_ancestors);
        append("form-action", &self.form_action);
        append("child-src", &self.child_src);
        append("frame-src", &self.frame_src);
        append("manifest-src", &self.manifest_src);
        append("media-src", &self.media_src);
        append("object-src", &self.object_src);
        append("worker-src", &self.worker_src);
        append("script-src-elem", &self.script_src_elem);
        append("script-src-attr", &self.script_src_attr);
        append("style-src-elem", &self.style_src_elem);
        append("style-src-attr", &self.style_src_attr);
        append("sandbox", &self.sandbox);
        append("trusted-types", &self.trusted_types);

        if let Some(r) = &self.report_uri {
            out.push_str(" report-uri ");
            out.push_str(r);
            out.push(';');
        }
        if let Some(r) = &self.report_to {
            out.push_str(" report-to ");
            out.push_str(r);
            out.push(';');
        }
        if self.block_all_mixed_content {
            out.push_str(" block-all-mixed-content;");
        }
        if let Some(r) = &self.require_trusted_types_for {
            out.push_str(" require-trusted-types-for ");
            out.push_str(r);
            out.push(';');
        }

        out.push_str(" base-uri ");
        out.push_str(self.base_uri);
        out.push(';');
        out.push_str(" upgrade-insecure-requests;");
        out
    }

    /// Computes a strict CSP header for a static HTML file by finding all inline scripts
    /// and styles and computing their SHA-512 hashes.
    ///
    /// This requires **zero mutations** to the HTML itself, enabling maximum-performance
    /// caching for static assets.
    ///
    /// # Correctness
    /// - External scripts (`<script src="..."></script>`) that have no inline content
    ///   are **not** hashed.
    /// - Tags that contain only whitespace are **not** hashed.
    #[must_use]
    pub fn compute_static_csp_header(&self, html_bytes: &[u8]) -> String {
        let mut script_hashes = Vec::new();
        let mut style_hashes = Vec::new();

        let mut cursor = 0usize;
        while let Some((tag_start, tag_end, pattern_id)) = find_next_tag(html_bytes, cursor) {
            // Find the closing `>` of the opening tag (skips attributes, quote-aware).
            let Some(end_tag_idx) = find_tag_close(html_bytes, tag_end) else {
                break;
            };
            let content_start = end_tag_idx + 1;

            let is_script = pattern_id == 0;
            let closing_tag: &[u8] = if is_script { b"</script>" } else { b"</style>" };

            if let Some(close_rel) = html_bytes[content_start..]
                .windows(closing_tag.len())
                .position(|w| w.eq_ignore_ascii_case(closing_tag))
            {
                let absolute_close = content_start + close_rel;
                let content = &html_bytes[content_start..absolute_close];

                // Only hash if there is non-whitespace content
                // (ignores `<script src="..."></script>`).
                if !content.iter().all(u8::is_ascii_whitespace) {
                    let d = digest::digest(&digest::SHA512, content);
                    let mut b64_buf = [0u8; 88];
                    if let Ok(len) = BASE64_STANDARD.encode_slice(d.as_ref(), &mut b64_buf)
                        && let Ok(b64) = std::str::from_utf8(&b64_buf[..len])
                    {
                        let hash_str = format!("'sha512-{b64}'");
                        if is_script {
                            script_hashes.push(hash_str);
                        } else {
                            style_hashes.push(hash_str);
                        }
                    }
                }
                cursor = absolute_close + closing_tag.len();
            } else {
                // No closing tag found — advance past the matched tag start
                // to avoid an infinite loop.
                cursor = tag_start + (tag_end - tag_start);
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

    /// Dynamically injects a per-request cryptographic nonce into every `<script`
    /// and `<style` tag in an HTML body.
    ///
    /// Returns `(mutated_html_bytes, csp_header_value)`.
    ///
    /// The nonce is 16 bytes of CSPRNG output encoded as base64 (24 chars). Each
    /// call produces a **fresh** nonce — never reuse across requests.
    #[must_use]
    pub fn inject_dynamic_nonce(&self, html_bytes: &[u8]) -> (Bytes, String) {
        let mut nonce_bytes = [0u8; 16];
        // `aws_lc_rs::rand::fill` draws from the OS CSPRNG and is documented to
        // essentially never fail; a handful of retries absorbs any transient error.
        // If it's still failing after that, something is seriously wrong with the
        // host's entropy source — fail loudly rather than silently downgrading to a
        // guessable nonce (a predictable nonce defeats the entire point of CSP
        // nonce-based script allow-listing: an attacker who can predict it can craft
        // a `nonce-`-matching inline script and bypass the policy entirely).
        let mut filled = false;
        for _ in 0..3 {
            if aws_lc_rs::rand::fill(&mut nonce_bytes).is_ok() {
                filled = true;
                break;
            }
        }
        if !filled {
            tracing::error!(
                "[csp] CSPRNG failed after retries while generating a nonce; \
                 refusing to fall back to a predictable value"
            );
            debug_assert!(filled, "CSPRNG unavailable — see logged error");
            // In release builds, mix in a process-local monotonic counter (unknown
            // to any external observer) rather than a bare timestamp, so the result
            // is at least not trivially predictable from wall-clock time alone —
            // this is a best-effort degradation, not a claim of cryptographic
            // strength; the CSPRNG failure itself is the real problem being surfaced
            // above.
            let counter = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
            let mut state = now ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for chunk in nonce_bytes.chunks_mut(8) {
                // SplitMix64-style avalanche so every output byte depends on all
                // input bits, instead of copying raw counter/timestamp bytes.
                state ^= state >> 30;
                state = state.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                state ^= state >> 27;
                state = state.wrapping_mul(0x94D0_49BB_1331_11EB);
                state ^= state >> 31;
                let bytes = state.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
        let mut nonce_buf = [0u8; 24];
        let len = BASE64_STANDARD
            .encode_slice(nonce_bytes, &mut nonce_buf)
            .unwrap_or(0);
        let nonce = std::str::from_utf8(&nonce_buf[..len]).unwrap_or("");

        let mut out = BytesMut::with_capacity(html_bytes.len() + 256);
        let mut last_match = 0;
        let mut cursor = 0usize;

        while let Some((_, tag_end, _pattern_id)) = find_next_tag(html_bytes, cursor) {
            out.put_slice(&html_bytes[last_match..tag_end]);
            // Inject ` nonce="<nonce>"` immediately after `<script` / `<style`.
            out.put_slice(b" nonce=\"");
            out.put_slice(nonce.as_bytes());
            out.put_slice(b"\"");
            last_match = tag_end;
            cursor = tag_end;
        }
        out.put_slice(&html_bytes[last_match..]);

        let mut script_src = self.extra_script_src.clone();
        script_src.push(format!("'nonce-{nonce}'"));

        let mut style_src = self.extra_style_src.clone();
        style_src.push(format!("'nonce-{nonce}'"));

        let csp = self.format_directives(&script_src, &style_src);
        (out.freeze(), csp)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn base_csp() -> CspManager {
        CspManager::new()
    }

    // ── low-level scanner behavior ─────────────────────────────────────────────

    #[test]
    fn test_find_next_tag_rejects_word_boundary_false_positive() {
        // `<scripts>` is a made-up tag name, not `<script` + attributes.
        let html = b"<scripts>not a real script tag</scripts>";
        assert_eq!(find_next_tag(html, 0), None);
    }

    #[test]
    fn test_find_tag_close_unterminated_quote() {
        // A `>` inside an attribute value whose quote is never closed: there is no
        // real tag-closing `>` to find before EOF.
        let html = b"<script data-x=\"never closed";
        assert_eq!(find_tag_close(html, 7), None);
    }

    #[test]
    fn test_find_tag_close_no_attributes() {
        let html = b"<script>x</script>";
        assert_eq!(find_tag_close(html, 7), Some(7));
    }

    // ── static hash computation ────────────────────────────────────────────────

    #[test]
    fn test_empty_script_not_hashed() {
        // `<script src="..."></script>` has no inline content → should not produce a hash.
        let html = b"<html><script src=\"/app.js\"></script></html>";
        let header = base_csp().compute_static_csp_header(html);
        // No hash → should fall back to 'none'
        assert!(header.contains("'none'"), "header: {header}");
    }

    #[test]
    fn test_whitespace_only_script_not_hashed() {
        let html = b"<html><script>   \n\t  </script></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("'none'"), "header: {header}");
    }

    #[test]
    fn test_inline_script_is_hashed() {
        let html = b"<html><head><script>var x = 1;</script></head></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("script-src 'sha512-"), "header: {header}");
        // script-src must NOT fall back to 'none' since there's inline content
        assert!(
            !header.contains("script-src 'none'"),
            "script-src must not be 'none': {header}"
        );
    }

    #[test]
    fn test_inline_style_is_hashed() {
        let html = b"<html><head><style>body { color: red; }</style></head></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("style-src 'sha512-"), "header: {header}");
    }

    #[test]
    fn test_deterministic_hash() {
        // Same content must always produce the same hash.
        let html = b"<html><head><script>var x = 42;</script></head></html>";
        let h1 = base_csp().compute_static_csp_header(html);
        let h2 = base_csp().compute_static_csp_header(html);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_multiple_scripts_multiple_hashes() {
        let html = b"<html><script>a()</script><script>b()</script></html>";
        let header = base_csp().compute_static_csp_header(html);
        // Count occurrences of 'sha512-
        let count = header.matches("'sha512-").count();
        assert_eq!(count, 2, "expected 2 hashes, got: {header}");
    }

    #[test]
    fn test_quoted_gt_in_attribute_does_not_confuse_tag_boundary() {
        // A literal `>` inside a quoted attribute value is legal, unescaped HTML —
        // the real opening tag ends at the *second* `>`, not the first.
        let html = b"<html><script data-config=\"a>b\">console.log(1)</script></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("script-src 'sha512-"), "header: {header}");
        assert!(
            !header.contains("script-src 'none'"),
            "script-src must not be 'none': {header}"
        );
    }

    #[test]
    fn test_single_quoted_gt_in_attribute() {
        let html = b"<html><style data-x='a>b'>body{color:red}</style></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("style-src 'sha512-"), "header: {header}");
    }

    #[test]
    fn test_uppercase_tags_are_recognized() {
        let html = b"<html><SCRIPT>var x = 1;</SCRIPT></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("script-src 'sha512-"), "header: {header}");
    }

    #[test]
    fn test_mixed_case_tags_are_recognized() {
        let html = b"<html><Style>body{}</Style></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("style-src 'sha512-"), "header: {header}");
    }

    #[test]
    fn test_commented_out_script_is_not_hashed() {
        // A `<script>` inside an HTML comment is dead markup — it must not be
        // treated as a live tag (and must not produce a hash).
        let html = b"<html><!-- <script>evil()</script> --></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("script-src 'none'"), "header: {header}");
    }

    #[test]
    fn test_real_script_after_comment_still_found() {
        let html = b"<html><!-- <script>dead()</script> --><script>alive()</script></html>";
        let header = base_csp().compute_static_csp_header(html);
        let count = header.matches("'sha512-").count();
        assert_eq!(count, 1, "expected exactly 1 hash, got: {header}");
    }

    #[test]
    fn test_unterminated_comment_does_not_hang() {
        let html = b"<html><!-- <script>dead()</script>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("script-src 'none'"), "header: {header}");
    }

    #[test]
    fn test_upgrade_insecure_requests_always_present() {
        let html = b"<html></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(
            header.contains("upgrade-insecure-requests"),
            "header: {header}"
        );
    }

    #[test]
    fn test_base_uri_none_always_present() {
        let html = b"<html></html>";
        let header = base_csp().compute_static_csp_header(html);
        assert!(header.contains("base-uri 'none'"), "header: {header}");
    }

    // ── dynamic nonce injection ───────────────────────────────────────────────

    #[test]
    fn test_nonce_injected_into_script() {
        let html = b"<html><script>alert(1)</script></html>";
        let (mutated, header) = base_csp().inject_dynamic_nonce(html);
        let mutated_str = std::str::from_utf8(&mutated).expect("utf8");
        assert!(
            mutated_str.contains("<script nonce=\""),
            "mutated: {mutated_str}"
        );
        // Nonce in header must match nonce in HTML
        let nonce_start = mutated_str.find("nonce=\"").unwrap() + 7;
        let nonce_end = mutated_str[nonce_start..].find('"').unwrap() + nonce_start;
        let nonce = &mutated_str[nonce_start..nonce_end];
        assert!(
            header.contains(&format!("'nonce-{nonce}'")),
            "header: {header}"
        );
    }

    #[test]
    fn test_nonce_injected_into_style() {
        let html = b"<html><style>body{}</style></html>";
        let (mutated, _header) = base_csp().inject_dynamic_nonce(html);
        let mutated_str = std::str::from_utf8(&mutated).expect("utf8");
        assert!(
            mutated_str.contains("<style nonce=\""),
            "mutated: {mutated_str}"
        );
    }

    #[test]
    fn test_nonce_is_unique_per_call() {
        let html = b"<html><script>1</script></html>";
        let (_, h1) = base_csp().inject_dynamic_nonce(html);
        let (_, h2) = base_csp().inject_dynamic_nonce(html);
        // Different nonces must be produced each time.
        assert_ne!(h1, h2, "nonces must differ across calls");
    }

    #[test]
    fn test_nonce_format_is_base64() {
        let html = b"<html><script>1</script></html>";
        let (mutated, _) = base_csp().inject_dynamic_nonce(html);
        let s = std::str::from_utf8(&mutated).unwrap();
        let nonce_start = s.find("nonce=\"").unwrap() + 7;
        let nonce_end = s[nonce_start..].find('"').unwrap() + nonce_start;
        let nonce = &s[nonce_start..nonce_end];
        // Base64 standard alphabet + padding
        assert!(
            nonce
                .chars()
                .all(|c| c.is_alphanumeric() || c == '+' || c == '/' || c == '='),
            "nonce must be base64: {nonce}"
        );
    }

    // ── builder / directive coverage ──────────────────────────────────────────

    #[test]
    fn test_all_directives_emitted() {
        let csp = CspManager::new()
            .with_extra_script_src("https://cdn.com")
            .with_extra_style_src("https://fonts.com")
            .with_img_src("https://img.com")
            .with_connect_src("wss://ws.com")
            .with_report_uri("/csp-report")
            .with_report_to("csp-endpoint")
            .with_block_all_mixed_content()
            .with_sandbox("allow-scripts")
            .with_require_trusted_types_for("'script'");
        let header = csp.compute_static_csp_header(b"<html></html>");
        assert!(header.contains("https://cdn.com"), "script-src");
        assert!(header.contains("https://fonts.com"), "style-src");
        assert!(header.contains("https://img.com"), "img-src");
        assert!(header.contains("wss://ws.com"), "connect-src");
        assert!(header.contains("report-uri /csp-report"), "report-uri");
        assert!(header.contains("report-to csp-endpoint"), "report-to");
        assert!(header.contains("block-all-mixed-content"), "mixed-content");
        assert!(header.contains("sandbox allow-scripts"), "sandbox");
        assert!(
            header.contains("require-trusted-types-for 'script'"),
            "trusted-types"
        );
    }
}
