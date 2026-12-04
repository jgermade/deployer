//! `OciArtifactSource` against a minimal in-process OCI registry.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use deployer_targets::OciArtifactSource;
use deployer_targets::s3::{ArtifactSource, TITLE_ANNOTATION};
use oci_client::client::{ClientConfig, ClientProtocol, ImageLayer};
use serde_json::{Value, json};

const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const LAYER_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";

fn digest(bytes: &[u8]) -> String {
    ImageLayer::new(bytes.to_vec(), LAYER_TYPE.into(), None).sha256_digest()
}

#[derive(Default)]
struct Registry {
    manifests: HashMap<String, Vec<u8>>,
    blobs: HashMap<String, Vec<u8>>,
}

async fn serve_path(State(registry): State<Arc<Registry>>, Path(path): Path<String>) -> Response {
    if let Some((_, reference)) = path.split_once("/manifests/") {
        return match registry.manifests.get(reference) {
            Some(body) => (
                [
                    (header::CONTENT_TYPE, MANIFEST_TYPE.to_owned()),
                    (
                        header::HeaderName::from_static("docker-content-digest"),
                        reference.to_owned(),
                    ),
                ],
                body.clone(),
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if let Some((_, blob)) = path.split_once("/blobs/") {
        return match registry.blobs.get(blob) {
            Some(body) => body.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

/// Starts a registry and returns its `host:port`.
async fn start(registry: Registry) -> String {
    let app = Router::new()
        .route("/v2/", get(|| async { "{}" }))
        .route("/v2/{*path}", get(serve_path))
        .with_state(Arc::new(registry));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("127.0.0.1:{}", addr.port())
}

fn source() -> OciArtifactSource {
    OciArtifactSource::with_config(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    })
}

struct Layer {
    bytes: Vec<u8>,
    annotations: Value,
    /// Bytes actually served (to simulate tampering); defaults to `bytes`.
    served: Option<Vec<u8>>,
}

fn file(path: &str, content: &str) -> Layer {
    Layer {
        bytes: content.as_bytes().to_vec(),
        annotations: json!({ TITLE_ANNOTATION: path }),
        served: None,
    }
}

/// Builds a registry holding one artifact; returns it with the manifest digest.
fn artifact(layers: Vec<Layer>) -> (Registry, String) {
    let mut registry = Registry::default();
    let config = b"{}".to_vec();
    let config_digest = digest(&config);
    registry.blobs.insert(config_digest.clone(), config.clone());

    let descriptors: Vec<Value> = layers
        .into_iter()
        .map(|layer| {
            let d = digest(&layer.bytes);
            let descriptor = json!({
                "mediaType": LAYER_TYPE,
                "digest": d,
                "size": layer.bytes.len(),
                "annotations": layer.annotations,
            });
            registry
                .blobs
                .insert(d, layer.served.unwrap_or(layer.bytes));
            descriptor
        })
        .collect();
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "artifactType": "application/vnd.example.site",
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": config_digest,
            "size": config.len(),
        },
        "layers": descriptors,
    }))
    .expect("manifest");
    let manifest_digest = digest(&manifest);
    registry.manifests.insert(manifest_digest.clone(), manifest);
    (registry, manifest_digest)
}

async fn fetch(layers: Vec<Layer>) -> Result<Vec<(String, String)>, String> {
    let (registry, manifest_digest) = artifact(layers);
    let host = start(registry).await;
    let files = source()
        .files(&format!("{host}/owner/site"), &manifest_digest)
        .await?;
    Ok(files
        .into_iter()
        .map(|f| (f.path, String::from_utf8(f.bytes).expect("utf8")))
        .collect())
}

#[tokio::test]
async fn reads_files_named_by_title() {
    let files = fetch(vec![
        file("index.html", "<h1>hi</h1>"),
        file("css/site.css", "body{}"),
    ])
    .await
    .expect("files");
    assert_eq!(
        files,
        [
            ("index.html".to_owned(), "<h1>hi</h1>".to_owned()),
            ("css/site.css".to_owned(), "body{}".to_owned()),
        ]
    );
}

#[tokio::test]
async fn tampered_blob_is_rejected() {
    let mut layer = file("index.html", "<h1>signed</h1>");
    layer.served = Some(b"<h1>evil!!</h1>".to_vec());
    let err = fetch(vec![layer]).await.expect_err("tampered");
    assert!(err.contains("index.html"), "{err}");
}

#[tokio::test]
async fn oversized_blob_is_rejected() {
    let mut layer = file("index.html", "small");
    layer.served = Some(vec![b'x'; 10_000]);
    assert!(fetch(vec![layer]).await.is_err());
}

#[tokio::test]
async fn layer_without_title_is_rejected() {
    let mut layer = file("index.html", "x");
    layer.annotations = json!({});
    let err = fetch(vec![layer]).await.expect_err("no title");
    assert!(err.contains(TITLE_ANNOTATION), "{err}");
}

#[tokio::test]
async fn packed_directory_is_rejected() {
    let mut layer = file("site", "tarball");
    layer.annotations = json!({ TITLE_ANNOTATION: "site", "io.deis.oras.content.unpack": "true" });
    let err = fetch(vec![layer]).await.expect_err("packed");
    assert!(err.contains("packed directory"), "{err}");
}

#[tokio::test]
async fn traversal_in_title_is_rejected() {
    let err = fetch(vec![file("../../etc/passwd", "x")])
        .await
        .expect_err("traversal");
    assert!(err.contains("invalid file path"), "{err}");
}

#[tokio::test]
async fn manifest_not_matching_digest_is_rejected() {
    let (mut registry, manifest_digest) = artifact(vec![file("index.html", "x")]);
    // Serve a different manifest under the requested digest.
    let (other, other_digest) = artifact(vec![file("index.html", "evil")]);
    let body = other.manifests[&other_digest].clone();
    registry.manifests.insert(manifest_digest.clone(), body);
    registry.blobs.extend(other.blobs);
    let host = start(registry).await;
    let err = source()
        .files(&format!("{host}/owner/site"), &manifest_digest)
        .await
        .expect_err("mismatch");
    assert!(err.contains("manifest"), "{err}");
}

#[test]
fn annotations_are_a_map() {
    // Guards the JSON shape used above against typos.
    let layer = file("a", "b");
    let map: BTreeMap<String, String> = serde_json::from_value(layer.annotations).expect("map");
    assert_eq!(map[TITLE_ANNOTATION], "a");
}
