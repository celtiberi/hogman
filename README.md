# Hogman has moved

The Hogman project is now maintained at **https://github.com/galderwood/hogman**.

This repository is an archived migration stub kept solely to serve the signed `v2026.12.07-4389e73-bridge` update bridge release so previously installed clients running `hogman update` automatically migrate to `galderwood/hogman`.

## Verification

- All release binaries, tarballs, and manifests here are byte-for-byte copies of https://github.com/galderwood/hogman/releases/tag/v2026.12.07-4389e73, verified by `hogman update` using the pinned Ed25519 and ML-DSA-87 manifest signatures (`hogman-SHA256SUMS.sig` and `hogman-SHA256SUMS.mldsa87.sig`). The `-bridge` tag suffix exists only because GitHub Immutable Releases permanently reserves tag names previously published on this repository path.
- GitHub Sigstore artifact attestations for these exact file digests are published on `galderwood/hogman`:

```sh
gh attestation verify <asset> --repo galderwood/hogman
```

For source code, issues, security policy, and all future releases, visit https://github.com/galderwood/hogman.
