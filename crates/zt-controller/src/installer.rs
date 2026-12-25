//! Manually provisioned Windows bootstrap MSI for signed-in console users.
//! Never feeds the signed automatic update channel or device API.

use crate::App;
use crate::admin_api::{Perm, Session};
use crate::error::{ApiError, ApiResult};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

const MAX_MSI: u64 = 64 * 1024 * 1024;

#[derive(Deserialize, Serialize, Clone)]
struct Metadata {
    version: String,
    size: u64,
    sha256: String,
    lab_only: bool,
}

pub(crate) struct Installer {
    meta: Metadata,
    bytes: Bytes,
}

impl Installer {
    // Load once, serving only the exact bytes verified at startup. An absent
    // or invalid package must never prevent the controller from starting.
    pub(crate) fn load(state: &Path) -> Option<Self> {
        match Self::read(&state.join("installers")) {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!(error = %e, "Windows installer unavailable");
                None
            }
        }
    }

    fn read(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join("windows-x64.json");
        if !path.try_exists()? {
            return Ok(None);
        }
        let json = std::fs::File::open(path)?;
        ensure!(json.metadata()?.len() <= 4096, "invalid MSI metadata size");
        let meta: Metadata = serde_json::from_reader(json.take(4096))?;
        ensure!(
            meta.version.len() <= 32
                && meta.version.split('.').count() == 3
                && meta
                    .version
                    .split('.')
                    .all(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())),
            "invalid MSI version"
        );
        ensure!((8..=MAX_MSI).contains(&meta.size), "invalid MSI size");
        let file = std::fs::File::open(dir.join("windows-x64.msi"))?;
        let mut bytes = Vec::new();
        file.take(meta.size + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == meta.size
                && bytes.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
                && meta
                    .sha256
                    .eq_ignore_ascii_case(&zt_wire::update::hex(&crate::auth::sha256(&bytes))),
            "Windows package does not match the configured MSI"
        );
        Ok(Some(Self {
            meta,
            bytes: bytes.into(),
        }))
    }

    fn attachment(&self) -> Response {
        let filename = format!(
            "attachment; filename=\"ZenTrust-{}-x64.msi\"",
            self.meta.version
        );
        (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CONTENT_DISPOSITION, filename.as_str()),
                (header::CACHE_CONTROL, "private, no-store"),
            ],
            self.bytes.clone(),
        )
            .into_response()
    }
}

pub(crate) fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/downloads/windows-x64", get(info))
        .route("/downloads/windows-x64.msi", get(download))
}

async fn info(State(app): State<Arc<App>>, session: Session) -> ApiResult<Json<Option<Metadata>>> {
    session.require(Perm::View)?;
    Ok(Json(app.windows_installer.as_ref().map(|i| i.meta.clone())))
}

async fn download(State(app): State<Arc<App>>, session: Session) -> ApiResult<Response> {
    session.require(Perm::View)?;
    let file = app
        .windows_installer
        .as_ref()
        .ok_or_else(ApiError::not_found)?;
    Ok(file.attachment())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_serves_the_verified_bootstrap_file() {
        let state = crate::testing::temp_dir("msi");
        let dir = state.join("installers");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Installer::load(&state).is_none());
        let file = dir.join("windows-x64.msi");
        let metadata = dir.join("windows-x64.json");
        let data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1fixture";
        let mut meta = Metadata {
            version: "1.2.3".into(),
            size: data.len() as u64,
            sha256: zt_wire::update::hex(&crate::auth::sha256(data)),
            lab_only: true,
        };
        std::fs::write(&metadata, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(Installer::load(&state).is_none());
        std::fs::write(&file, data).unwrap();
        let bundle = Installer::load(&state).unwrap();
        std::fs::write(&file, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1altered").unwrap();
        assert!(Installer::load(&state).is_none());
        let response = bundle.attachment();
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"ZenTrust-1.2.3-x64.msi\""
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(
            &axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap()[..],
            data
        );
        std::fs::write(&file, data).unwrap();
        meta.version = "1.2.3\r\n".into();
        std::fs::write(&metadata, serde_json::to_vec(&meta).unwrap()).unwrap();
        assert!(Installer::load(&state).is_none());
        std::fs::remove_dir_all(state).unwrap();
    }
}
