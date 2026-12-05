//! Sandboxed in-memory JavaScript transform powered by embedded QuickJS
//! (`rquickjs`, the same engine underneath AWS LLRT).
//!
//! Security invariants:
//! - Pure ECMAScript only: **zero** filesystem, **zero** network/fetch,
//!   **zero** environment variables, **zero** subprocess/shell access.
//! - Hard memory cap (`64 MiB`), hard stack cap (`1 MiB`), and hard CPU
//!   deadline via QuickJS's interrupt handler (default `2s`, max `10s`).
//! - Every output file path is validated through [`crate::transform::sanitize_rel_path`]
//!   and total file count / byte size are enforced after execution.

use std::time::{Duration, Instant};

use rquickjs::{Array, Context, Function, Object, Runtime, TypedArray, Value};

use crate::TriggerContext;
use crate::s3::ArtifactFile;
use crate::transform::sanitize_rel_path;

/// Maximum JS transform script length (64 KiB).
pub const MAX_JS_SCRIPT_BYTES: usize = 64 * 1024;
/// Maximum heap memory allocated by one JS transform runtime (64 MiB).
pub const MAX_JS_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum JS call stack size (1 MiB).
pub const MAX_JS_STACK_BYTES: usize = 1024 * 1024;
/// Default CPU timeout for one JS transform invocation.
pub const DEFAULT_JS_TIMEOUT_MS: u64 = 2_000;
/// Hard upper bound on a JS transform's CPU timeout.
pub const MAX_JS_TIMEOUT_MS: u64 = 10_000;

/// Runs a sandboxed JS transform `(files, ctx) => files` in an isolated
/// QuickJS runtime.
///
/// Each input file is exposed as `{ path: string, bytes: Uint8Array, text: string | null }`.
/// Each returned element must be `{ path: string, text?: string, bytes?: Uint8Array | number[] }`.
/// If `text` is a string, its UTF-8 bytes are used; otherwise `bytes` is used.
pub fn run_js_transform(
    files: Vec<ArtifactFile>,
    script: &str,
    ctx_meta: &TriggerContext,
    version: &str,
    timeout_ms: Option<u64>,
) -> Result<Vec<ArtifactFile>, String> {
    if script.trim().is_empty() {
        return Err("js transform script must not be empty".into());
    }
    if script.len() > MAX_JS_SCRIPT_BYTES {
        return Err(format!(
            "js transform script exceeds {MAX_JS_SCRIPT_BYTES} bytes"
        ));
    }

    let timeout = Duration::from_millis(
        timeout_ms
            .unwrap_or(DEFAULT_JS_TIMEOUT_MS)
            .clamp(10, MAX_JS_TIMEOUT_MS),
    );
    let deadline = Instant::now() + timeout;

    let runtime = Runtime::new().map_err(|e| format!("cannot initialize QuickJS runtime: {e}"))?;
    runtime.set_memory_limit(MAX_JS_MEMORY_BYTES);
    runtime.set_max_stack_size(MAX_JS_STACK_BYTES);
    runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

    // `Context::full` provides standard ECMAScript built-ins (JSON, Array, Map,
    // Set, RegExp, Uint8Array, Math, Date) with zero OS/FS/Net/Env APIs.
    let context =
        Context::full(&runtime).map_err(|e| format!("cannot initialize QuickJS context: {e}"))?;

    context.with(|ctx| {
        // Build `files` JS array.
        let js_files =
            Array::new(ctx.clone()).map_err(|e| format!("cannot allocate JS files array: {e}"))?;
        for (idx, file) in files.iter().enumerate() {
            let obj = Object::new(ctx.clone())
                .map_err(|e| format!("cannot allocate JS file object: {e}"))?;
            obj.set("path", file.path.as_str())
                .map_err(|e| format!("cannot set file.path: {e}"))?;
            let bytes_arr = TypedArray::<u8>::new_copy(ctx.clone(), &file.bytes)
                .map_err(|e| format!("cannot copy file.bytes: {e}"))?;
            obj.set("bytes", bytes_arr)
                .map_err(|e| format!("cannot set file.bytes: {e}"))?;
            match std::str::from_utf8(&file.bytes) {
                Ok(text) => obj
                    .set("text", text)
                    .map_err(|e| format!("cannot set file.text: {e}"))?,
                Err(_) => obj
                    .set("text", Value::new_null(ctx.clone()))
                    .map_err(|e| format!("cannot set null file.text: {e}"))?,
            }
            js_files
                .set(idx, obj)
                .map_err(|e| format!("cannot push file into JS array: {e}"))?;
        }

        // Build `ctx` JS object from TriggerContext + version.
        let js_ctx = Object::new(ctx.clone())
            .map_err(|e| format!("cannot allocate JS ctx object: {e}"))?;
        let short_sha = ctx_meta
            .sha
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("");
        js_ctx
            .set("version", version)
            .map_err(|e| format!("cannot set ctx.version: {e}"))?;
        js_ctx
            .set("kind", ctx_meta.kind.as_str())
            .map_err(|e| format!("cannot set ctx.kind: {e}"))?;
        js_ctx
            .set("tag", ctx_meta.tag.as_deref())
            .map_err(|e| format!("cannot set ctx.tag: {e}"))?;
        js_ctx
            .set("branch", ctx_meta.branch.as_deref())
            .map_err(|e| format!("cannot set ctx.branch: {e}"))?;
        js_ctx
            .set("sha", ctx_meta.sha.as_deref())
            .map_err(|e| format!("cannot set ctx.sha: {e}"))?;
        js_ctx
            .set("short_sha", short_sha)
            .map_err(|e| format!("cannot set ctx.short_sha: {e}"))?;
        js_ctx
            .set("repo", ctx_meta.repo.as_deref())
            .map_err(|e| format!("cannot set ctx.repo: {e}"))?;

        // Compile the user script into a callable `(files, ctx) => ...` function.
        // Supports either an expression `(files, ctx) => ...` or a named
        // `function transform(files, ctx) { ... }`.
        let wrapped = format!(
            "\"use strict\";\nconst __user = (function() {{\n  return ({script});\n}})();\n__user"
        );
        let func: Function = match ctx.eval::<Function, _>(wrapped) {
            Ok(f) => f,
            Err(_) => {
                let fallback = format!(
                    "\"use strict\";\n{script}\nif (typeof transform !== 'function') {{ throw new TypeError('JS transform must evaluate to a function or define function transform(files, ctx)'); }}\ntransform"
                );
                ctx.eval::<Function, _>(fallback)
                    .map_err(|e| format_js_err(&ctx, e, "compile"))?
            }
        };

        let result: Value = func
            .call((js_files, js_ctx))
            .map_err(|e| format_js_err(&ctx, e, "execute"))?;

        let out_arr = result
            .into_array()
            .ok_or_else(|| "js transform must return an array of file objects".to_owned())?;

        let mut out = Vec::with_capacity(out_arr.len());
        for idx in 0..out_arr.len() {
            let item: Value = out_arr
                .get(idx)
                .map_err(|e| format!("cannot read output file #{idx}: {e}"))?;
            let obj = item
                .into_object()
                .ok_or_else(|| format!("js transform output element #{idx} must be an object"))?;

            let raw_path: String = obj
                .get("path")
                .map_err(|e| format!("output element #{idx} missing string 'path': {e}"))?;
            let path = sanitize_rel_path(&raw_path)?;

            let text_val: Value = obj
                .get("text")
                .map_err(|e| format!("cannot read output element #{idx} 'text': {e}"))?;
            let bytes = if let Some(s) = text_val.as_string() {
                s.to_string()
                    .map_err(|e| format!("invalid UTF-8 in output element #{idx} 'text': {e}"))?
                    .into_bytes()
            } else {
                let bytes_val: Value = obj
                    .get("bytes")
                    .map_err(|e| format!("cannot read output element #{idx} 'bytes': {e}"))?;
                extract_bytes(bytes_val, idx)?
            };

            out.push(ArtifactFile { path, bytes });
        }

        Ok(out)
    })
}

fn extract_bytes(val: Value<'_>, idx: usize) -> Result<Vec<u8>, String> {
    if let Ok(ta) = TypedArray::<u8>::from_value(val.clone()) {
        let len = ta.len();
        let obj = ta.as_object();
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let key = u32::try_from(i).map_err(|_| format!("output element #{idx} too large"))?;
            let b: u8 = obj
                .get(key)
                .map_err(|e| format!("output element #{idx} bytes[{i}] read error: {e}"))?;
            out.push(b);
        }
        return Ok(out);
    }
    if let Some(arr) = val.into_array() {
        let mut out = Vec::with_capacity(arr.len());
        for i in 0..arr.len() {
            let n: u8 = arr
                .get(i)
                .map_err(|e| format!("output element #{idx} bytes[{i}] is not a byte: {e}"))?;
            out.push(n);
        }
        return Ok(out);
    }
    Err(format!(
        "js transform output element #{idx} must provide 'text' (string) or 'bytes' (Uint8Array / number[])"
    ))
}

fn format_js_err(ctx: &rquickjs::Ctx<'_>, err: rquickjs::Error, phase: &str) -> String {
    let exc = ctx.catch();
    if let Some(obj) = exc.as_object()
        && let Ok(msg) = obj.get::<_, String>("message")
    {
        return format!("js transform {phase} error: {msg}");
    }
    format!("js transform {phase} error: {err}")
}
