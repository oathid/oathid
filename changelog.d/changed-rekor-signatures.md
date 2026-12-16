- Each release also writes its cosign signatures to Rekor, the public transparency log
  of Sigstore. Next to each `.sig` file, the release has a `.bundle` file with the proof
  of the log entry. The guide `docs/how-to/verify-signatures.md` tells how to examine a
  signature with the public key and with its log entry.
