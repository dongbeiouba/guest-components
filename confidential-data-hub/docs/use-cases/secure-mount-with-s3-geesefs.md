# Secure mount with S3 (GeeseFS)

This guide helps a user

- Mount an S3 bucket inside a TEE environment with [GeeseFS](https://github.com/yandex-cloud/geesefs)
- Optionally keep the data in the bucket client-side encrypted with gocryptfs

The plugin works with any S3 API compatible service, e.g. AWS S3, Ceph RGW, MinIO or
Yandex Object Storage. The bucket is mounted from inside the guest, so neither the
plaintext of the data nor the credentials are exposed to the untrusted host.

## Preliminaries

Users should prepare the following

- An S3 bucket `<bucket>` and its endpoint `<endpoint>`, plus an access key id / secret access key pair
- `geesefs` installed into `/usr/local/bin` of the guest rootfs, and `gocryptfs` as well if client-side encryption is used
- A guest with `/dev/fuse` available and `CONFIG_FUSE_FS` enabled in the guest kernel
- A CDH built with the `geesefs` feature, which is not enabled by default to keep the plugin
  out of the TCB of guests that do not use it, e.g. `cargo build -p confidential-data-hub --features geesefs`

If the data in the bucket should be client-side encrypted, follow the [gocryptfs part of
the Aliyun OSS guide](secure-mount-with-aliyun-oss.md#create-the-gocryptfs-and-upload-to-the-oss-storage)
to create the ciphertext directory tree and upload it to the bucket.

## Secure mount inside a TEE environment

Firstly, build the [CDH client tool](../../README.md#client-tool) and [CDH](../../README.md#confidential-data-hub), then run CDH

```shell
confidential-data-hub
```

Prepare a request JSON `storage.json`

```json
{
    "volume_type": "s3-geesefs",
    "options": {
        "akId": "sealed.***",
        "akSecret": "sealed.***",
        "bucket": "<bucket>",
        "path": "<bucket-path>",
        "url": "<endpoint>",
        "region": "",
        "encrypted": "gocryptfs",
        "encPasswd": "<PASSWORD>",
        "otherOpts": "-o allow_other --memory-limit 1000",
        "readonly": "false"
    },
    "flags": [],
    "mount_point": "/mnt/target-path"
}
```

The fields of `options` are

- `akId`: the access key id of the bucket. Either a plaintext value or a [sealed secret](../SEALED_SECRET.md), as in the example above.
- `akSecret`: the secret access key of the bucket. Either a plaintext value or a [sealed secret](../SEALED_SECRET.md).
- `bucket`: the name of the bucket.
- `path`: the sub-path inside the bucket to mount. Leave empty to mount the whole bucket.
- `url`: the endpoint of the S3 service, e.g. `https://s3.example.com`.
- `region`: the region of the S3 service. Leave empty to let GeeseFS auto-detect it.
- `encrypted`: if set to `gocryptfs`, the bucket holds a gocryptfs filesystem. GeeseFS then
  mounts the ciphertext on an intermediate directory and gocryptfs exposes the plaintext at
  `mount_point`. Any other value (like empty) mounts the bucket directly.
- `encPasswd`: the gocryptfs password, only used if `encrypted` is `gocryptfs`. This can also be a [sealed secret](../SEALED_SECRET.md).
- `otherOpts`: extra command line options passed to GeeseFS, e.g. `--subdomain` to use
  virtual-hosted-style addressing instead of the default path-style one.
- `readonly`: if `"true"`, the filesystem is mounted read-only.

The credentials are written to a `0600` file in a temporary directory in AWS shared config
format and passed to GeeseFS via `--shared-config`, so they never appear on the command line.

:warning: **Warning:** If any [sealed secret](../SEALED_SECRET.md) is used, the CDH will try to access the relative KMS service (probably KBS).

:warning: **Warning:** Terminate the connection to the S3 service with TLS (`https://` endpoint,
and a CA the guest trusts). With a plaintext `http://` endpoint the untrusted host sees all
traffic, which defeats the purpose of mounting the bucket from inside the guest.

Make request to CDH

```shell
ttrpc-cdh-tool secure-mount --storage-path storage.json

# Check the target path to see if mount succeeds
ls /mnt/target-path
```
