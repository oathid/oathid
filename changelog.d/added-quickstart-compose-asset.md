- Each release has the asset `compose.yaml`: the quickstart stack of that release. It
  pins the server image of the release, the UI images and the other images to their
  digests, and contains its configuration files. Download the file and run
  `docker compose up`. A clone and a build are not necessary. The signed
  `checksums.txt` has the checksum of `compose.yaml`.
