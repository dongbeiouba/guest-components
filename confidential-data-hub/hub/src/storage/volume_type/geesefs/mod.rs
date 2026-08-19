// Copyright (c) 2025 Confidential Containers Authors
//
// SPDX-License-Identifier: Apache-2.0
//

pub mod error;

use std::{collections::HashMap, os::unix::fs::PermissionsExt, process::Stdio};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::{fs, io::AsyncWriteExt, process::Command};
use tracing::{debug, error};
use uuid::Uuid;

use super::{get_plaintext_secret, SecureMount};
use error::{GeesefsError, Result};

/// GeeseFS S3 filesystem client binary
const GEESEFS_BIN: &str = "/usr/local/bin/geesefs";

/// Gocryptfs binary
const GOCRYPTFS_BIN: &str = "/usr/local/bin/gocryptfs";

/// Name of the file that contains the S3 credentials in AWS shared config format
const CREDENTIAL_FILE: &str = "s3_credentials";

/// Name of the file that contains gocryptfs password
const GOCRYPTFS_PASSWD_FILE: &str = "gocryptfs_passwd";

/// Name of the file that geesefs logs are redirected to
const GEESEFS_LOG_FILE: &str = "geesefs.log";

/// Parameters of a `s3-geesefs` secure mount. The field names follow the
/// `alibaba-cloud-oss` volume type where the semantics are the same, so that
/// CSI plugins can share the same code path for both.
#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct S3Parameters {
    /// Access key id. Either a plaintext value or a sealed secret.
    #[serde(rename = "akId")]
    pub ak_id: String,

    /// Secret access key. Either a plaintext value or a sealed secret.
    #[serde(rename = "akSecret")]
    pub ak_secret: String,

    /// Name of the bucket to be mounted.
    pub bucket: String,

    /// Sub-path inside the bucket to be mounted. Empty means the whole bucket.
    #[serde(default)]
    pub path: String,

    /// Endpoint of the S3 service, e.g. `https://storage.example.com`.
    pub url: String,

    /// Region of the S3 service. Auto-detected when empty.
    #[serde(default)]
    pub region: String,

    /// If set to `gocryptfs`, the bucket contains a gocryptfs filesystem that
    /// will be decrypted inside the guest before being exposed at the mount
    /// point.
    #[serde(default)]
    pub encrypted: String,

    /// Password of the gocryptfs filesystem. Either a plaintext value or a
    /// sealed secret. Only used if `encrypted` is `gocryptfs`.
    #[serde(rename = "encPasswd", default)]
    pub enc_passwd: String,

    /// Extra command line options passed to geesefs.
    #[serde(rename = "otherOpts", default)]
    pub other_opts: String,

    /// Whether the mount point is read-only.
    #[serde(default)]
    pub readonly: String,
}

pub(crate) struct Geesefs;

impl Geesefs {
    async fn real_mount(
        &self,
        options: &HashMap<String, String>,
        _flags: &[String],
        mount_point: &str,
    ) -> Result<()> {
        let parameters = serde_json::to_string(options)?;
        let parameters: S3Parameters = serde_json::from_str(&parameters)?;

        // unseal the credentials. They never leave the guest in plaintext.
        let plain_ak_id = get_plaintext_secret(&parameters.ak_id).await?;
        let plain_ak_secret = get_plaintext_secret(&parameters.ak_secret).await?;

        // create temp directory to store metadata for this mount operation
        let tempdir = tempfile::tempdir()?;

        // create the credential file for geesefs
        let credential_path = tempdir.path().join(CREDENTIAL_FILE);
        let credential_path = credential_path.to_string_lossy().to_string();
        let mut credential_file = fs::File::create(&credential_path).await?;
        let mut permissions = credential_file.metadata().await?.permissions();
        permissions.set_mode(0o600);
        credential_file.set_permissions(permissions).await?;
        credential_file
            .write_all(
                format!(
                    "[default]\naws_access_key_id = {plain_ak_id}\naws_secret_access_key = {plain_ak_secret}\n"
                )
                .as_bytes(),
            )
            .await?;
        credential_file.sync_all().await?;
        drop(credential_file);

        let log_path = tempdir.path().join(GEESEFS_LOG_FILE);
        let log_path = log_path.to_string_lossy().to_string();

        if parameters.encrypted == "gocryptfs" {
            // geesefs exposes the ciphertext, gocryptfs decrypts it to the mount point
            let cipher_dir = create_cipher_dir().await?;
            self.mount_geesefs(&parameters, &credential_path, &log_path, &cipher_dir)
                .await?;

            let plain_passwd = get_plaintext_secret(&parameters.enc_passwd).await?;

            let gocryptfs_passwd_path = tempdir.path().join(GOCRYPTFS_PASSWD_FILE);
            let gocryptfs_passwd_path = gocryptfs_passwd_path.to_string_lossy().to_string();
            let mut gocryptfs_passwd = fs::File::create(&gocryptfs_passwd_path).await?;
            let mut permissions = gocryptfs_passwd.metadata().await?.permissions();
            permissions.set_mode(0o600);
            gocryptfs_passwd.set_permissions(permissions).await?;
            gocryptfs_passwd.write_all(plain_passwd.as_bytes()).await?;
            gocryptfs_passwd.sync_all().await?;
            drop(gocryptfs_passwd);

            let args = vec![
                cipher_dir,
                mount_point.to_string(),
                "-passfile".to_string(),
                gocryptfs_passwd_path,
                "-nosyslog".to_string(),
            ];
            let status = Command::new(GOCRYPTFS_BIN)
                .args(args)
                .spawn()
                .map_err(|e| {
                    error!("gocryptfs cmd fork failed: {e:?}");
                    GeesefsError::GocryptfsMountFailed
                })?
                .wait()
                .await?;
            if !status.success() {
                error!("gocryptfs mount failed: {status}");
                return Err(GeesefsError::GocryptfsMountFailed);
            }
        } else {
            self.mount_geesefs(&parameters, &credential_path, &log_path, mount_point)
                .await?;
        }

        Ok(())
    }

    /// Spawn geesefs to mount the bucket at `mount_point`.
    ///
    /// geesefs daemonizes itself once the filesystem is ready, thus the spawned
    /// process exits successfully while the mount stays alive. Its log is
    /// redirected to a file so that mount failures can be reported.
    async fn mount_geesefs(
        &self,
        parameters: &S3Parameters,
        credential_path: &str,
        log_path: &str,
        mount_point: &str,
    ) -> Result<()> {
        let mut args = vec![
            format!("--endpoint={}", parameters.url),
            format!("--shared-config={credential_path}"),
            format!("--log-file={log_path}"),
        ];
        if !parameters.region.is_empty() {
            args.push(format!("--region={}", parameters.region));
        }
        if parameters.readonly == "true" {
            args.push("-o".to_string());
            args.push("ro".to_string());
        }
        args.extend(parameters.other_opts.split_whitespace().map(str::to_string));
        let bucket = if parameters.path.is_empty() {
            parameters.bucket.clone()
        } else {
            format!("{}:{}", parameters.bucket, parameters.path)
        };
        args.push(bucket);
        args.push(mount_point.to_string());

        debug!("mounting s3 bucket with geesefs to {mount_point}");
        let status = Command::new(GEESEFS_BIN)
            .args(args)
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| {
                error!("geesefs cmd fork failed: {e:?}");
                GeesefsError::GeesefsMountFailed
            })?
            .wait()
            .await?;

        if !status.success() {
            let log = fs::read_to_string(log_path).await.unwrap_or_default();
            error!("geesefs mount failed: {status}, log: {log}");
            return Err(GeesefsError::GeesefsMountFailed);
        }

        Ok(())
    }
}

/// Create a directory that geesefs mounts the ciphertext filesystem on. It has
/// to outlive the mount operation, thus it is not a [`tempfile::TempDir`].
async fn create_cipher_dir() -> Result<String> {
    let path = format!(
        "/run/confidential-containers/cdh/geesefs-{}",
        Uuid::new_v4()
    );
    fs::create_dir_all(&path).await?;
    Ok(path)
}

#[async_trait]
impl SecureMount for Geesefs {
    /// Mount an S3 bucket to the given `mount_point` using geesefs.
    ///
    /// If `encrypted` is set to `gocryptfs`, the bucket holds a gocryptfs
    /// filesystem. The bucket is then mounted on an intermediate directory and
    /// gocryptfs exposes the plaintext at `mount_point`.
    ///
    /// This is a wrapper for inner function to convert error type.
    async fn mount(
        &mut self,
        options: &HashMap<String, String>,
        flags: &[String],
        mount_point: &str,
    ) -> super::Result<()> {
        self.real_mount(options, flags, mount_point)
            .await
            .map_err(|e| e.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_parameters() {
        let options = HashMap::from([
            ("akId".to_string(), "sealed.ak-id".to_string()),
            ("akSecret".to_string(), "sealed.ak-secret".to_string()),
            ("bucket".to_string(), "test-bucket".to_string()),
            ("path".to_string(), "/prefix".to_string()),
            ("url".to_string(), "https://s3.example.com".to_string()),
            ("otherOpts".to_string(), "-o allow_other".to_string()),
            // fields of the CSI protocol that geesefs does not consume
            ("volumeId".to_string(), "volume-1".to_string()),
        ]);

        let parameters = serde_json::to_string(&options).unwrap();
        let parameters: S3Parameters = serde_json::from_str(&parameters).unwrap();
        assert_eq!(
            parameters,
            S3Parameters {
                ak_id: "sealed.ak-id".to_string(),
                ak_secret: "sealed.ak-secret".to_string(),
                bucket: "test-bucket".to_string(),
                path: "/prefix".to_string(),
                url: "https://s3.example.com".to_string(),
                region: String::new(),
                encrypted: String::new(),
                enc_passwd: String::new(),
                other_opts: "-o allow_other".to_string(),
                readonly: String::new(),
            }
        );
    }

    #[test]
    fn parse_parameters_without_credentials_fails() {
        let options = HashMap::from([
            ("bucket".to_string(), "test-bucket".to_string()),
            ("url".to_string(), "https://s3.example.com".to_string()),
        ]);

        let parameters = serde_json::to_string(&options).unwrap();
        assert!(serde_json::from_str::<S3Parameters>(&parameters).is_err());
    }
}
