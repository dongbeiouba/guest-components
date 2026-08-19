// Copyright (c) 2023 Intel
//
// SPDX-License-Identifier: Apache-2.0
//

#[cfg(feature = "aliyun")]
pub mod aliyun;
pub mod blockdevice;
#[cfg(feature = "geesefs")]
pub mod geesefs;

use std::{collections::HashMap, str::FromStr};

use super::error::Result;

#[cfg(any(feature = "aliyun", feature = "geesefs"))]
use anyhow::Context;
use async_trait::async_trait;

use serde::Deserialize;
use strum::EnumString;
#[cfg(any(feature = "aliyun", feature = "geesefs"))]
use tracing::debug;

#[derive(EnumString, PartialEq, Debug)]
pub enum Volume {
    #[cfg(feature = "aliyun")]
    #[strum(serialize = "alibaba-cloud-oss")]
    AliOss,

    #[strum(serialize = "block-device")]
    BlockDevice,

    #[cfg(feature = "geesefs")]
    #[strum(serialize = "s3-geesefs")]
    S3Geesefs,
}

/// Get the plaintext of a mount parameter. Parameters that carry sensitive
/// information are sealed secrets, which are unsealed inside the guest,
/// optionally gated on remote attestation.
#[cfg(any(feature = "aliyun", feature = "geesefs"))]
pub(crate) async fn get_plaintext_secret(secret: &str) -> anyhow::Result<String> {
    if secret.starts_with("sealed.") {
        debug!("detected sealed secret");
        let unsealed = crate::secret::unseal_secret(secret.as_bytes()).await?;

        String::from_utf8(unsealed).context("convert to String failed")
    } else {
        Ok(secret.into())
    }
}

/// Indicating a mount point and its parameters.
#[derive(PartialEq, Clone, Debug, Deserialize)]
pub struct Storage {
    /// Driver name of the mount plugin.
    pub volume_type: String,

    /// A key-value map to provide extra mount settings.
    pub options: HashMap<String, String>,

    /// A flag set to provide extra mount settings. This vector can also
    /// contain string type parameters.
    pub flags: Vec<String>,

    /// The target mount point.
    pub mount_point: String,
}

#[async_trait]
pub trait SecureMount {
    /// Mount the volume to `mount_point` due to the given options.
    async fn mount(
        &mut self,
        options: &HashMap<String, String>,
        flags: &[String],
        mount_point: &str,
    ) -> Result<()>;
}

impl Storage {
    pub async fn mount(&self) -> Result<String> {
        let volume_type = Volume::from_str(&self.volume_type)?;
        match volume_type {
            #[cfg(feature = "aliyun")]
            Volume::AliOss => {
                let mut oss = aliyun::Oss {};
                oss.mount(&self.options, &self.flags, &self.mount_point)
                    .await?;
                Ok(self.mount_point.clone())
            }
            Volume::BlockDevice => {
                let mut bd = blockdevice::BlockDevice::default();
                bd.mount(&self.options, &self.flags, &self.mount_point)
                    .await?;
                Ok(self.mount_point.clone())
            }
            #[cfg(feature = "geesefs")]
            Volume::S3Geesefs => {
                let mut geesefs = geesefs::Geesefs {};
                geesefs
                    .mount(&self.options, &self.flags, &self.mount_point)
                    .await?;
                Ok(self.mount_point.clone())
            }
        }
    }
}
