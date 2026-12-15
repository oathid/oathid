# Use a list of breached passwords

OathID refuses a new password that is in a list of breached passwords (NIST SP
800-63B-4). The person then gets the message `error.password_breached` and selects a
different password. OathID ships no list. You download the list of
[Pwned Passwords](https://haveibeenpwned.com/Passwords), make a signed bundle from
it, and give the bundle to the server. The server operates without a connection to
the internet. [Intelligence bundles](../reference/intelligence-bundles.md) gives the
format.

The check finds the SHA-1 hash of the password as the person typed it. If the NFKC
form of the password is different, the check also finds the hash of the NFKC form.

## The warning

If a flow definition of a tenant has the method `password` and no list is loaded,
`GET /admin/v1/tenants/{tenant_id}` gives `"warnings": ["breached_passwords_missing"]`.
The warning stops when the server loads a bundle of the type `breached_passwords`.

## Make the bundle

Do these steps on a computer with a connection to the internet. The computer must have
free disk space for the file and the bundle: approximately 55 GB for each 1 billion
lines of the file.

1. Download the SHA-1 hashes into one file with the official
   [downloader of Pwned Passwords](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader).
   Do not select the NTLM hashes. Each line of the file has a hash in 40
   hexadecimal digits, a colon and a count. The file has more than 1 billion lines
   in ascending order of the hash.
2. Make a signing key pair one time:

   ```bash
   oathid intel keygen --out /secure/oathid-intel
   ```

   The command writes the private key `/secure/oathid-intel.key` (mode 0600) and the
   public key `/secure/oathid-intel.pub`. It also writes the key ID. Keep the private
   key on this computer only.
3. Record the key ID and the SHA-256 checksum of the public key file:

   ```bash
   sha256sum /secure/oathid-intel.pub
   ```
4. Make the bundle:

   ```bash
   oathid intel build --type breached_passwords --in pwnedpasswords.txt \
     --key /secure/oathid-intel.key --out breached-passwords.bundle
   ```

   The command reads the file as a stream and uses little memory. For 1 billion
   lines, it takes approximately 2 to 3 minutes on a computer with a fast local disk,
   and more time on a slow disk. It writes a bundle of approximately 8 GB for each 1
   billion lines. It stops with an error if a line is not in ascending order.

## Carry the bundle to an air-gapped site

1. Copy these two files to the removable medium that your site approves:
   - The bundle, for example `breached-passwords.bundle`
   - The public key, for example `oathid-intel.pub`
2. Do not copy the private key.
3. At the site, calculate the SHA-256 checksum of the public key file on the medium.
   Compare it with the checksum of step 3 of "Make the bundle". Get that checksum
   through a channel that is different from the medium, for example a telephone
   call.
4. Start the server. Compare the key ID in the log with the key ID of step 3 of
   "Make the bundle".

The server does not load a bundle with a signature that is not valid. Thus a change
of the bundle on the medium does not go into the server. But a different public key
on the medium can accept a different bundle. Thus the comparison of the checksum is
necessary.

## Configure the server

| Variable | Value |
|---|---|
| `OATHID_INTEL_DIR` | The directory of the bundles |
| `OATHID_INTEL_PUBLIC_KEYS` | A comma-separated list of public key files. A file can have more than one key. |

1. Put the bundle in the directory of `OATHID_INTEL_DIR`. Each process of the role
   `all` or `api` reads the bundles: give each process access to the directory.
2. Set the two variables.
3. Start the server.

The server loads each regular file of the directory. It ignores a file with a name
that starts with `.`. An incorrect value of a variable, or a directory that does not
exist, stops the start with an error.

## The examination at the start

The server examines each bundle in the background, and the listeners start at the
same time. The examination reads all the file. Until the examination of a bundle
ends, the server operates without that bundle: the check accepts each password, and
the warning stays.

For a bundle of 8 GB, the examination takes approximately 10 to 30 seconds on a fast
local disk. On a slow disk, the time is the size divided by the read speed: at
125 MB/s, it takes approximately 65 seconds.

The log gives the result of each file:

| Message | Meaning |
|---|---|
| `intelligence bundle loaded` | The bundle is valid and the check uses it. The log gives the file, the type, the number of records, the creation time, the key ID and the duration in seconds. |
| `intelligence bundle not loaded` | The bundle is not valid. The member `err` gives the cause. |
| `intelligence bundles not loaded` | The server cannot read the directory. The member `err` gives the cause. No bundle loads. |
| `intelligence bundle removed` | The file of a loaded bundle changed. The check operates without the bundle until the restart. See "Update the list". |

The causes of `intelligence bundle not loaded`:

| `err` | Cause | Correction |
|---|---|---|
| `no public key has the key ID …` | The public key of the bundle is not in `OATHID_INTEL_PUBLIC_KEYS`. | Add the public key file to the list. |
| `the signature is not valid` | The bundle changed after the signature, or a different key signed it. | Copy the bundle again. |
| `the file size does not agree with the number of records` | The file is not complete. | Copy the bundle again. |
| `the file is not an intelligence bundle` | The file is not a bundle. | Remove the file from the directory. |
| `the type "…" is not known` | This release of OathID does not have the type of the bundle. | Remove the file, or update OathID. |
| `the format version … is not supported` | This release of OathID does not have the format of the bundle. | Update OathID, or make the bundle again with this release. |
| `the record size … is not correct for the type …`, `the type field of the header is not valid`, `a reserved field of the header is not zero`, `the bundle has no records`, `the records are not in ascending order` | The tool that made the bundle is not correct, or the file is damaged. | Make the bundle again with `oathid intel build`. |

The log contains no hash values.

## Update the list

1. Make a new bundle with the same key.
2. Put the new bundle in the directory with a new file name. Do not copy it over the
   loaded bundle.
3. Remove the previous bundle from the directory.
4. Restart the server.

The server reads the loaded file until the restart. If the file changes, the server
removes the bundle and writes the log message `intelligence bundle removed`. Then the
check operates without that bundle until the restart.

To change the signing key, add the new public key file to
`OATHID_INTEL_PUBLIC_KEYS`. Remove the previous public key file when no bundle in the
directory uses the previous key.
