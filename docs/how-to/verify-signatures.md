# Examine the signatures of a release

This guide examines the cosign signatures of an OathID release without access to the
internet. Use it at an air-gapped site before you install a release.

## Signatures of a release

Each signed release has these signatures:

| Item | Signature | Location of the signature |
|---|---|---|
| `checksums.txt` | `checksums.txt.sig` | Asset of the GitHub release |
| Each archive `oathid_<version>_<os>_<arch>.tar.gz` | `<archive>.sig` | Asset of the GitHub release |
| The image `ghcr.io/oathid/oathid:<version>` | The tag `sha256-<digest>.sig` | The registry, in the same repository as the image |
| The copy of the image on Docker Hub, `docker.io/oathid/oathid:<version>` | The tag `sha256-<digest>.sig` | Docker Hub, in the repository `oathid/oathid` |

`checksums.txt` has the SHA-256 checksum of each archive and of each SBOM file.

The image on Docker Hub has the same digest as the image on `ghcr.io`. The first
releases are only on `ghcr.io`. To use the Docker Hub image in this guide, use
`docker.io/oathid/oathid` in place of `ghcr.io/oathid/oathid` in step 2. Then the field
`docker-reference` of step 5 gives `docker.io/oathid/oathid`.

The project signs with a key pair, and does not put the signatures in the public
transparency log of Sigstore. Thus each cosign command in this guide has
`--insecure-ignore-tlog=true`. Only the public key is necessary. Access to the internet
is not necessary.

The public key is the file `deploy/cosign.pub` of the repository. Each signed release
has a copy of it, the asset `cosign.pub`.

The release notes tell if a release has signatures. A release without signatures has
the text "This release has no cosign signatures." at the end of its release notes.

## Prerequisites

- cosign 2 on the connected computer and at the site. The release workflow uses
  cosign v2.6.6:

  ```bash
  go install github.com/sigstore/cosign/v2/cmd/cosign@v2.6.6
  ```

- On the connected computer: the GitHub CLI `gh`, signed in with `gh auth login`. The
  repository `oathid/oathid` and the image `ghcr.io/oathid/oathid` are public.
- At the site: `sha256sum` (Linux) or `shasum` (macOS)
- At the site, for procedure B of step 5: a private OCI registry

The examples use the release 0.2.0. Set the version of your release:

```bash
VERSION=0.2.0
```

## 1. Get the release files and the public key

Do this step on the connected computer.

1. Download all the assets of the release:

   ```bash
   gh release download "v$VERSION" --repo oathid/oathid --dir "oathid-$VERSION"
   ```

   The folder has the archives, the SBOM files, `checksums.txt`, the `.sig` files and
   `cosign.pub`.

2. Get the public key `deploy/cosign.pub` from the repository, at the tag of the
   release:

   ```bash
   gh api "repos/oathid/oathid/contents/deploy/cosign.pub?ref=v$VERSION" \
     -H "Accept: application/vnd.github.raw" > cosign.pub.repository
   ```

3. Compare the two copies of the public key:

   ```bash
   cmp "oathid-$VERSION/cosign.pub" cosign.pub.repository
   ```

   If `cmp` shows a difference, stop. Do not use this release. Report the problem as
   [SECURITY.md](../../SECURITY.md) tells.

4. Compare the fingerprint of the public key with the fingerprint of the trusted copy
   of your site:

   ```bash
   openssl pkey -pubin -in "oathid-$VERSION/cosign.pub" -outform DER | sha256sum
   openssl pkey -pubin -in /path/to/trusted/cosign.pub -outform DER | sha256sum
   ```

   On macOS, use `shasum -a 256` in place of `sha256sum`. The fingerprint compares
   the keys, not the text of the files. Thus different line ends do not change it.

   If the two fingerprints are not the same, stop. Do not use this release. Speak to
   the maintainers: possibly the project replaced the key pair.

The two copies of step 3 come from the same repository. Thus step 3 finds only an
error in the release. Step 4 gives the trust. Make the trusted copy one time. Get the
SHA-256 fingerprint of the key from the maintainers, through a channel that is not
GitHub. If it is the same as the fingerprint of the downloaded `cosign.pub`, keep this
file as the trusted copy. The key changes only when the project replaces the key
pair.

## 2. Copy the image and its signatures

Do this step on the connected computer. The image is public, thus a login to the
registry is not necessary.

1. Write the image and its signatures to a folder:

   ```bash
   cosign save "ghcr.io/oathid/oathid:$VERSION" --dir "oathid-$VERSION/image"
   ```

   The folder has the OCI layout of the image for all platforms, and its signature.

2. Move the folder `oathid-$VERSION` to the site with your approved procedure.

## 3. Examine checksums.txt

Do this step and the subsequent steps at the site.

```bash
cd "oathid-$VERSION"
```

```bash
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true \
  --signature checksums.txt.sig checksums.txt
```

The command must show `Verified OK`. If it shows a different result, stop. Do not use
this release.

> **Note:** cosign can show two warnings: "Skipping tlog verification is an insecure
> practice" and "Could not fetch trusted_root.json from the TUF repository". These
> warnings are correct for this procedure. The check does not use the transparency log
> or the TUF repository.

## 4. Examine an archive

1. Compare the archives with `checksums.txt`.

   On Linux:

   ```bash
   sha256sum --ignore-missing -c checksums.txt
   ```

   On macOS:

   ```bash
   shasum -a 256 --ignore-missing -c checksums.txt
   ```

   The command must show `OK` for each file. If it shows `FAILED`, stop. Do not use
   this file.

2. Optional: examine the signature of one archive:

   ```bash
   cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true \
     --signature "oathid_${VERSION}_linux_amd64.tar.gz.sig" \
     "oathid_${VERSION}_linux_amd64.tar.gz"
   ```

   The command must show `Verified OK`.

## 5. Examine the image

Use procedure A or procedure B.

### Procedure A: examine the image folder

```bash
cosign verify --key cosign.pub --insecure-ignore-tlog=true --local-image image
```

### Procedure B: load the image into a private registry, then examine it

1. Load the image and its signature into your registry. Use the name of your
   registry:

   ```bash
   cosign load --dir image "registry.example.internal/oathid/oathid:$VERSION"
   ```

2. Examine the image in your registry:

   ```bash
   cosign verify --key cosign.pub --insecure-ignore-tlog=true \
     "registry.example.internal/oathid/oathid:$VERSION"
   ```

### Result

The command shows "The signatures were verified against the specified public key".
Then it shows the signed data. The field `docker-manifest-digest` gives the digest of
the image. The field `docker-reference` gives `ghcr.io/oathid/oathid`, also when the
image is in your registry.

Write down the digest. Deploy the image with this digest, not with the tag. A tag can
move to a different image. A digest cannot. For example:

```text
registry.example.internal/oathid/oathid@sha256:<digest>
```

## Problems

| Message | Cause | Action |
|---|---|---|
| `invalid signature when validating ASN.1 encoded signature` | The file is not the file that the project signed, or the public key is not correct. | Stop. Download the files and the key again, and do the procedure again. If the error stays, report it as SECURITY.md tells. |
| `no signatures found` | The image has no signature. The release is not signed, or the copy has no signature. `docker save` and `skopeo copy` do not copy the signature. | Copy the image with `cosign save` and `cosign load`. If the release is not signed, its release notes tell it. |
| `no matching signatures` | The signature of the image is not from the private key of this public key. | Stop. Compare the public key with your trusted copy, as in step 1. |
