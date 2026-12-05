//! Stage 3 (`transform`): safe, shell-free transformation of fetched file
//! artifacts before delivery.
//!
//! Supported transforms (zero external dependencies):
//! - [`TransformStep::Subdir`]: keep only files under a relative subdirectory
//!   (e.g. `dist`) and strip that prefix.
//! - [`TransformStep::StripPrefix`]: strip a leading relative prefix from all
//!   file paths.
//! - [`TransformStep::ExtractTar`]: extract uncompressed POSIX/ustar `.tar`
//!   archives from fetched files with strict anti-traversal, symlink/device
//!   rejection, file-count, and uncompressed-size caps.

use crate::s3::ArtifactFile;

/// Maximum number of files produced by a transform pipeline.
pub const MAX_TRANSFORM_FILES: usize = 2_000;
/// Maximum total uncompressed bytes produced by a transform pipeline (128 MiB).
pub const MAX_TRANSFORM_BYTES: usize = 128 * 1024 * 1024;

/// A single transformation step applied to fetched [`ArtifactFile`] entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransformStep {
    /// Keep only entries under `path` (e.g. `"dist"`) and strip that prefix.
    Subdir { path: String },
    /// Strip a leading directory prefix from every entry path.
    StripPrefix { prefix: String },
    /// Rename/move a single file path inside the artifact tree.
    Rename { from: String, to: String },
    /// Extract any `.tar`, `.tar.gz`, or `.tgz` file in the input set,
    /// stripping up to `strip_components` leading path segments.
    ExtractTar { strip_components: u8 },
    /// Extract any `.zip` file in the input set with anti-zip-slip, symlink
    /// rejection, and hard anti-zip-bomb size/count caps.
    ExtractZip { strip_components: u8 },
    /// Execute a sandboxed in-memory JavaScript function `(files, ctx) => files`
    /// via embedded QuickJS (`rquickjs`), with zero OS/FS/Net/Env access.
    Js {
        script: String,
        timeout_ms: Option<u64>,
    },
}

/// Applies `steps` sequentially to `files`, enforcing strict path and size
/// invariants at every step.
pub fn apply(
    files: Vec<ArtifactFile>,
    steps: &[TransformStep],
) -> Result<Vec<ArtifactFile>, String> {
    apply_with_context(files, steps, &crate::TriggerContext::default(), "")
}

/// Applies `steps` sequentially to `files`, substituting safe trigger
/// placeholders (`{{version}}`, `{{tag}}`, `{{branch}}`, `{{sha}}`,
/// `{{short_sha}}`, `{{repo}}`) in path arguments before enforcing path
/// traversal and size invariants.
pub fn apply_with_context(
    mut files: Vec<ArtifactFile>,
    steps: &[TransformStep],
    ctx: &crate::TriggerContext,
    version: &str,
) -> Result<Vec<ArtifactFile>, String> {
    for step in steps {
        files = match step {
            TransformStep::Subdir { path } => {
                let rendered = ctx.render_template(path, version);
                apply_subdir(files, &rendered)?
            }
            TransformStep::StripPrefix { prefix } => {
                let rendered = ctx.render_template(prefix, version);
                apply_strip_prefix(files, &rendered)?
            }
            TransformStep::Rename { from, to } => {
                let rendered_from = ctx.render_template(from, version);
                let rendered_to = ctx.render_template(to, version);
                apply_rename(files, &rendered_from, &rendered_to)?
            }
            TransformStep::ExtractTar { strip_components } => {
                apply_extract_tar(files, *strip_components)?
            }
            TransformStep::ExtractZip { strip_components } => {
                apply_extract_zip(files, *strip_components)?
            }
            TransformStep::Js { script, timeout_ms } => {
                crate::js_transform::run_js_transform(files, script, ctx, version, *timeout_ms)?
            }
        };
        enforce_limits(&files)?;
    }
    Ok(files)
}

fn apply_rename(
    files: Vec<ArtifactFile>,
    from: &str,
    to: &str,
) -> Result<Vec<ArtifactFile>, String> {
    let norm_from = sanitize_rel_path(from)?;
    let norm_to = sanitize_rel_path(to)?;
    Ok(files
        .into_iter()
        .map(|mut f| {
            if f.path == norm_from {
                f.path = norm_to.clone();
            }
            f
        })
        .collect())
}

fn enforce_limits(files: &[ArtifactFile]) -> Result<(), String> {
    if files.len() > MAX_TRANSFORM_FILES {
        return Err(format!(
            "transform produced {} files (limit {MAX_TRANSFORM_FILES})",
            files.len()
        ));
    }
    let total: usize = files.iter().map(|f| f.bytes.len()).sum();
    if total > MAX_TRANSFORM_BYTES {
        return Err(format!(
            "transform produced {total} bytes (limit {MAX_TRANSFORM_BYTES})"
        ));
    }
    Ok(())
}

/// Normalizes and validates a relative POSIX path. Rejects absolute paths,
/// `..` traversal, empty segments, NUL bytes, and backslashes.
pub fn sanitize_rel_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(format!("invalid path {raw:?}: illegal character"));
    }
    let trimmed = raw.trim_start_matches("./");
    if trimmed.starts_with('/') {
        return Err(format!("absolute path {raw:?} is not allowed"));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(format!("path traversal in {raw:?} is not allowed")),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(format!("path {raw:?} resolves to empty"));
    }
    Ok(parts.join("/"))
}

fn apply_subdir(files: Vec<ArtifactFile>, raw_subdir: &str) -> Result<Vec<ArtifactFile>, String> {
    let subdir = sanitize_rel_path(raw_subdir)?;
    let prefix = format!("{subdir}/");
    let mut out = Vec::new();
    for file in files {
        let clean = sanitize_rel_path(&file.path)?;
        if let Some(rest) = clean.strip_prefix(&prefix)
            && !rest.is_empty()
        {
            out.push(ArtifactFile {
                path: rest.to_owned(),
                bytes: file.bytes,
            });
        }
    }
    if out.is_empty() {
        return Err(format!("subdir transform {subdir:?} matched no files"));
    }
    Ok(out)
}

fn apply_strip_prefix(
    files: Vec<ArtifactFile>,
    raw_prefix: &str,
) -> Result<Vec<ArtifactFile>, String> {
    let clean_prefix = sanitize_rel_path(raw_prefix)?;
    let prefix = format!("{clean_prefix}/");
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let clean = sanitize_rel_path(&file.path)?;
        let stripped = clean.strip_prefix(&prefix).unwrap_or(&clean);
        out.push(ArtifactFile {
            path: stripped.to_owned(),
            bytes: file.bytes,
        });
    }
    Ok(out)
}

fn is_gzip_tar(path: &str, bytes: &[u8]) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || (lower.ends_with(".tar") && bytes.starts_with(&[0x1f, 0x8b]))
}

fn gunzip_capped(compressed: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let decoder = flate2::read::GzDecoder::new(compressed);
    let cap = (MAX_TRANSFORM_BYTES + 1) as u64;
    let mut decompressed = Vec::new();
    decoder
        .take(cap)
        .read_to_end(&mut decompressed)
        .map_err(|e| format!("invalid gzip archive: {e}"))?;
    if decompressed.len() > MAX_TRANSFORM_BYTES {
        return Err(format!(
            "gzip archive exceeded {MAX_TRANSFORM_BYTES} bytes uncompressed limit"
        ));
    }
    Ok(decompressed)
}

fn apply_extract_tar(
    files: Vec<ArtifactFile>,
    strip_components: u8,
) -> Result<Vec<ArtifactFile>, String> {
    let mut out = Vec::new();
    let mut total_bytes: usize = 0;

    for file in files {
        let lower = file.path.to_ascii_lowercase();
        let is_tar =
            lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz");
        if !is_tar {
            let clean = sanitize_rel_path(&file.path)?;
            total_bytes = total_bytes
                .checked_add(file.bytes.len())
                .ok_or_else(|| "artifact size overflow".to_owned())?;
            if total_bytes > MAX_TRANSFORM_BYTES {
                return Err(format!(
                    "transform exceeded {MAX_TRANSFORM_BYTES} bytes limit"
                ));
            }
            out.push(ArtifactFile {
                path: clean,
                bytes: file.bytes,
            });
            continue;
        }
        if is_gzip_tar(&file.path, &file.bytes) {
            let tar_bytes = gunzip_capped(&file.bytes)?;
            extract_ustar(&tar_bytes, strip_components, &mut out, &mut total_bytes)?;
        } else {
            extract_ustar(&file.bytes, strip_components, &mut out, &mut total_bytes)?;
        }
    }

    Ok(out)
}

fn apply_extract_zip(
    files: Vec<ArtifactFile>,
    strip_components: u8,
) -> Result<Vec<ArtifactFile>, String> {
    use std::io::Read as _;

    let mut out = Vec::new();
    let mut total_bytes: usize = 0;

    for file in files {
        if !file.path.to_ascii_lowercase().ends_with(".zip") {
            let clean = sanitize_rel_path(&file.path)?;
            total_bytes = total_bytes
                .checked_add(file.bytes.len())
                .ok_or_else(|| "artifact size overflow".to_owned())?;
            if total_bytes > MAX_TRANSFORM_BYTES {
                return Err(format!(
                    "transform exceeded {MAX_TRANSFORM_BYTES} bytes limit"
                ));
            }
            out.push(ArtifactFile {
                path: clean,
                bytes: file.bytes,
            });
            continue;
        }

        let cursor = std::io::Cursor::new(&file.bytes);
        let mut archive =
            zip::ZipArchive::new(cursor).map_err(|e| format!("invalid zip archive: {e}"))?;
        if archive.len() > MAX_TRANSFORM_FILES {
            return Err(format!(
                "zip archive contains {} entries (limit {MAX_TRANSFORM_FILES})",
                archive.len()
            ));
        }

        for i in 0..archive.len() {
            let entry = archive
                .by_index(i)
                .map_err(|e| format!("cannot read zip entry #{i}: {e}"))?;
            let raw_name = entry
                .name()
                .map_err(|e| format!("invalid zip entry name #{i}: {e}"))?
                .into_owned();

            // Reject symlinks (both via zip helper and explicit Unix S_IFLNK mode bits).
            let unix_symlink = entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170_000) == 0o120_000);
            if entry.is_symlink() || unix_symlink {
                return Err(format!(
                    "unsafe zip entry {raw_name:?}: symlinks are not allowed"
                ));
            }
            if entry.is_dir() {
                continue;
            }

            let clean = sanitize_rel_path(&raw_name)?;
            let Some(final_path) = strip_n_components(&clean, strip_components) else {
                continue;
            };

            let remaining = MAX_TRANSFORM_BYTES.saturating_sub(total_bytes);
            let mut body = Vec::new();
            entry
                .take((remaining + 1) as u64)
                .read_to_end(&mut body)
                .map_err(|e| format!("cannot decompress zip entry {raw_name:?}: {e}"))?;
            if body.len() > remaining {
                return Err(format!(
                    "zip archive exceeded {MAX_TRANSFORM_BYTES} bytes uncompressed limit"
                ));
            }
            total_bytes = total_bytes
                .checked_add(body.len())
                .ok_or_else(|| "artifact size overflow".to_owned())?;
            if out.len() >= MAX_TRANSFORM_FILES {
                return Err(format!(
                    "transform exceeded {MAX_TRANSFORM_FILES} files limit"
                ));
            }
            out.push(ArtifactFile {
                path: final_path,
                bytes: body,
            });
        }
    }

    Ok(out)
}

fn parse_octal(field: &[u8]) -> Result<usize, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "invalid UTF-8 in tar numeric header".to_owned())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|_| format!("invalid octal field {s:?} in tar header"))
}

fn cstr(field: &[u8]) -> Result<&str, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| "invalid UTF-8 in tar header".to_owned())
}

fn extract_ustar(
    archive: &[u8],
    strip_components: u8,
    out: &mut Vec<ArtifactFile>,
    total_bytes: &mut usize,
) -> Result<(), String> {
    let mut offset = 0usize;
    while offset + 512 <= archive.len() {
        let header = &archive[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        offset += 512;

        let name = cstr(&header[0..100])?;
        let prefix = cstr(&header[345..500])?;
        let raw_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_octal(&header[124..136])?;
        let typeflag = header[156];

        let padded = size.div_ceil(512).saturating_mul(512);
        if offset.saturating_add(size) > archive.len() {
            return Err(format!("truncated tar entry {raw_path:?}"));
        }
        let body = &archive[offset..offset + size];
        offset = offset.saturating_add(padded);

        match typeflag {
            // Regular file ('0' or NUL).
            b'0' | 0 => {
                let clean = sanitize_rel_path(&raw_path)?;
                let stripped = strip_n_components(&clean, strip_components);
                let Some(final_path) = stripped else {
                    continue;
                };
                if out.len() >= MAX_TRANSFORM_FILES {
                    return Err(format!(
                        "tar archive exceeds {MAX_TRANSFORM_FILES} files limit"
                    ));
                }
                *total_bytes = total_bytes
                    .checked_add(body.len())
                    .ok_or_else(|| "tar archive size overflow".to_owned())?;
                if *total_bytes > MAX_TRANSFORM_BYTES {
                    return Err(format!(
                        "tar archive exceeds {MAX_TRANSFORM_BYTES} bytes limit"
                    ));
                }
                out.push(ArtifactFile {
                    path: final_path,
                    bytes: body.to_vec(),
                });
            }
            // Directory entry — skip safely (still validate path).
            b'5' => {
                let _ = sanitize_rel_path(&raw_path)?;
            }
            // Reject symlinks ('2'), hardlinks ('1'), devices ('3','4'), FIFOs ('6'), etc.
            other => {
                return Err(format!(
                    "unsupported or unsafe tar entry type {:?} for {raw_path:?}",
                    char::from(other)
                ));
            }
        }
    }
    Ok(())
}

fn strip_n_components(path: &str, n: u8) -> Option<String> {
    if n == 0 {
        return Some(path.to_owned());
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= usize::from(n) {
        return None;
    }
    Some(parts[usize::from(n)..].join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tar_entry(path: &str, typeflag: u8, body: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let p = path.as_bytes();
        header[..p.len()].copy_from_slice(p);
        header[100..108].copy_from_slice(b"0000644\0");
        let size_oct = format!("{:011o}\0", body.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        // Checksum field filled with spaces during calculation.
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(chk.as_bytes());

        let mut out = header.to_vec();
        out.extend_from_slice(body);
        let rem = body.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        out
    }

    fn finish_tar(mut data: Vec<u8>) -> Vec<u8> {
        data.resize(data.len() + 1024, 0);
        data
    }

    #[test]
    fn subdir_and_strip_prefix_work_and_reject_traversal() {
        let files = vec![
            ArtifactFile {
                path: "dist/index.html".into(),
                bytes: b"<h1>ok</h1>".to_vec(),
            },
            ArtifactFile {
                path: "README.md".into(),
                bytes: b"ignore".to_vec(),
            },
        ];
        let out = apply(
            files,
            &[TransformStep::Subdir {
                path: "dist".into(),
            }],
        )
        .expect("subdir");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path, "index.html");

        let bad = apply(
            vec![ArtifactFile {
                path: "../etc/passwd".into(),
                bytes: vec![],
            }],
            &[TransformStep::StripPrefix {
                prefix: "dist".into(),
            }],
        );
        assert!(bad.is_err());
    }

    #[test]
    fn extract_tar_unpacks_regular_files_and_strips_components() {
        let mut tar = Vec::new();
        tar.extend_from_slice(&make_tar_entry(
            "release-1.0/dist/app.js",
            b'0',
            b"console.log(1)",
        ));
        tar.extend_from_slice(&make_tar_entry(
            "release-1.0/dist/index.html",
            b'0',
            b"<html/>",
        ));
        let archive = finish_tar(tar);

        let out = apply(
            vec![ArtifactFile {
                path: "site.tar".into(),
                bytes: archive,
            }],
            &[
                TransformStep::ExtractTar {
                    strip_components: 1,
                },
                TransformStep::Subdir {
                    path: "dist".into(),
                },
            ],
        )
        .expect("extract + subdir");

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].path, "app.js");
        assert_eq!(out[1].path, "index.html");
    }

    #[test]
    fn extract_tar_rejects_symlinks_and_path_traversal() {
        let symlink_tar = finish_tar(make_tar_entry("evil", b'2', b""));
        let err = apply(
            vec![ArtifactFile {
                path: "a.tar".into(),
                bytes: symlink_tar,
            }],
            &[TransformStep::ExtractTar {
                strip_components: 0,
            }],
        )
        .expect_err("symlink must be rejected");
        assert!(err.contains("unsafe tar entry type"));

        let trav_tar = finish_tar(make_tar_entry("../escape.txt", b'0', b"nope"));
        let err = apply(
            vec![ArtifactFile {
                path: "b.tar".into(),
                bytes: trav_tar,
            }],
            &[TransformStep::ExtractTar {
                strip_components: 0,
            }],
        )
        .expect_err("traversal must be rejected");
        assert!(err.contains("traversal"));
    }

    #[test]
    fn trigger_context_renders_templates_and_validates_values() {
        let ctx = crate::TriggerContext {
            kind: "github_push".into(),
            tag: Some("v2.3.4".into()),
            branch: Some("main".into()),
            sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
            repo: Some("owner/app".into()),
        };
        assert_eq!(
            ctx.render_template("builds/{{branch}}/{{tag}}-{{short_sha}}", "v2.3.4"),
            "builds/main/v2.3.4-0123456"
        );
        assert!(crate::TriggerContext::clean(Some("../etc/passwd")).is_none());
        assert!(crate::TriggerContext::clean(Some("v1.0.0;rm -rf /")).is_none());
        assert_eq!(
            crate::TriggerContext::clean(Some("release/2026-12")),
            Some("release/2026-12".into())
        );

        let files = vec![ArtifactFile {
            path: "builds/main/index.html".into(),
            bytes: b"ok".to_vec(),
        }];
        let out = apply_with_context(
            files,
            &[TransformStep::Subdir {
                path: "builds/{{branch}}".into(),
            }],
            &ctx,
            "main",
        )
        .expect("context-aware subdir");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path, "index.html");
    }

    #[test]
    fn js_transform_uses_trigger_context_preserves_binary_and_enforces_sandbox() {
        let ctx = crate::TriggerContext {
            kind: "github_push".into(),
            tag: Some("v1.5.0".into()),
            branch: Some("main".into()),
            sha: Some("abcdef1234567890".into()),
            repo: Some("owner/app".into()),
        };
        let files = vec![
            ArtifactFile {
                path: "config.json".into(),
                bytes: b"{}".to_vec(),
            },
            ArtifactFile {
                path: "logo.bin".into(),
                bytes: vec![0xff, 0x00, 0xfe, 0x01],
            },
        ];

        // 1. Arrow function transforms JSON using ctx and preserves raw binary file.
        let script = r#"
            (files, ctx) => {
                if (typeof fetch !== 'undefined' || typeof process !== 'undefined' || typeof require !== 'undefined') {
                    throw new Error('sandbox leaked host globals');
                }
                return files.map(f =>
                    f.path === 'config.json'
                        ? { path: f.path, text: JSON.stringify({ version: ctx.version, branch: ctx.branch, short_sha: ctx.short_sha }) }
                        : { path: f.path, bytes: f.bytes }
                );
            }
        "#;
        let out = apply_with_context(
            files.clone(),
            &[TransformStep::Js {
                script: script.into(),
                timeout_ms: Some(1_000),
            }],
            &ctx,
            "v1.5.0",
        )
        .expect("js transform succeeded");
        assert_eq!(out.len(), 2);
        let cfg: serde_json::Value = serde_json::from_slice(&out[0].bytes).expect("valid json");
        assert_eq!(cfg["version"], "v1.5.0");
        assert_eq!(cfg["branch"], "main");
        assert_eq!(cfg["short_sha"], "abcdef1");
        assert_eq!(out[1].bytes, vec![0xff, 0x00, 0xfe, 0x01]);

        // 2. Named `function transform(files, ctx)` syntax also works.
        let named = apply_with_context(
            files.clone(),
            &[TransformStep::Js {
                script: "function transform(files, ctx) { return [{ path: 'version.txt', text: ctx.version }]; }".into(),
                timeout_ms: Some(1_000),
            }],
            &ctx,
            "v1.5.0",
        )
        .expect("named transform");
        assert_eq!(named[0].path, "version.txt");
        assert_eq!(named[0].bytes, b"v1.5.0");

        // 3. Infinite loop is aborted by the QuickJS interrupt handler timeout.
        let timeout_err = apply_with_context(
            files.clone(),
            &[TransformStep::Js {
                script: "(files, ctx) => { while (true) {} }".into(),
                timeout_ms: Some(50),
            }],
            &ctx,
            "v1.5.0",
        )
        .expect_err("infinite loop must be interrupted");
        assert!(
            timeout_err.contains("js transform execute error"),
            "unexpected error: {timeout_err}"
        );

        // 4. Path traversal in JS output is rejected by Rust sanitize_rel_path.
        let trav_err = apply_with_context(
            files,
            &[TransformStep::Js {
                script: "(files, ctx) => [{ path: '../evil.txt', text: 'nope' }]".into(),
                timeout_ms: Some(1_000),
            }],
            &ctx,
            "v1.5.0",
        )
        .expect_err("traversal must be rejected");
        assert!(trav_err.contains("traversal"), "unexpected: {trav_err}");
    }

    #[test]
    fn extract_tar_gz_and_zip_unpack_and_reject_traversal_and_symlinks() {
        use std::io::Write as _;

        // 1. .tar.gz extraction with strip_components=1.
        let mut raw_tar = Vec::new();
        raw_tar.extend_from_slice(&make_tar_entry(
            "release-1.0/index.html",
            b'0',
            b"<h1>ok</h1>",
        ));
        raw_tar.extend_from_slice(&make_tar_entry(
            "release-1.0/app.js",
            b'0',
            b"console.log(1)",
        ));
        let raw_tar = finish_tar(raw_tar);

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&raw_tar).expect("gz write");
        let tgz_bytes = gz.finish().expect("gz finish");

        let out = apply(
            vec![ArtifactFile {
                path: "bundle.tar.gz".into(),
                bytes: tgz_bytes,
            }],
            &[TransformStep::ExtractTar {
                strip_components: 1,
            }],
        )
        .expect("extract .tar.gz");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].path, "index.html");
        assert_eq!(out[1].path, "app.js");

        // 2. .zip extraction with strip_components=1.
        let mut zip_buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("pkg/dist/index.html", opts).expect("start");
            zw.write_all(b"<p>zip</p>").expect("write");
            zw.finish().expect("finish zip");
        }
        let zip_out = apply(
            vec![ArtifactFile {
                path: "site.zip".into(),
                bytes: zip_buf.into_inner(),
            }],
            &[
                TransformStep::ExtractZip {
                    strip_components: 1,
                },
                TransformStep::Subdir {
                    path: "dist".into(),
                },
            ],
        )
        .expect("extract zip + subdir");
        assert_eq!(zip_out.len(), 1);
        assert_eq!(zip_out[0].path, "index.html");
        assert_eq!(zip_out[0].bytes, b"<p>zip</p>");

        // 3. Zip-slip traversal is rejected.
        let mut bad_zip = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut bad_zip);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../escape.txt", opts).expect("start bad");
            zw.write_all(b"evil").expect("write bad");
            zw.finish().expect("finish bad");
        }
        let trav_err = apply(
            vec![ArtifactFile {
                path: "bad.zip".into(),
                bytes: bad_zip.into_inner(),
            }],
            &[TransformStep::ExtractZip {
                strip_components: 0,
            }],
        )
        .expect_err("zip-slip must be rejected");
        assert!(trav_err.contains("traversal"), "unexpected: {trav_err}");

        // 4. Zip symlink is rejected.
        let mut sym_zip = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut sym_zip);
            let opts = zip::write::SimpleFileOptions::default();
            zw.add_symlink("link.txt", "/etc/passwd", opts)
                .expect("symlink");
            zw.finish().expect("finish sym");
        }
        let sym_err = apply(
            vec![ArtifactFile {
                path: "sym.zip".into(),
                bytes: sym_zip.into_inner(),
            }],
            &[TransformStep::ExtractZip {
                strip_components: 0,
            }],
        )
        .expect_err("zip symlink must be rejected");
        assert!(sym_err.contains("symlink"), "unexpected: {sym_err}");
    }
}
