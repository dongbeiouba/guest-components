// Copyright (c) 2025 Confidential Containers Authors
//
// SPDX-License-Identifier: Apache-2.0
//

use thiserror::Error;

pub type Result<T> = std::result::Result<T, GeesefsError>;

#[derive(Error, Debug)]
pub enum GeesefsError {
    #[error("Error when getting plaintext of S3 parameters")]
    GetPlaintextParameter(#[from] anyhow::Error),

    #[error("Failed to mount the S3 bucket with geesefs")]
    GeesefsMountFailed,

    #[error("Gocryptfs decryption mount failed")]
    GocryptfsMountFailed,

    #[error("I/O error")]
    IOError(#[from] std::io::Error),

    #[error("Serialize/Deserialize failed")]
    SerdeError(#[from] serde_json::Error),
}
