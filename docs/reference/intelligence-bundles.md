# Intelligence bundles

An intelligence bundle is a signed file with data for the security functions of
OathID (record 0008). The server loads the bundles of a directory at the start. This
page gives the format version 1. [Use a list of breached passwords](../how-to/breached-passwords.md)
gives the procedure for the operator.

## Types

| Type | Record | Function |
|---|---|---|
| `breached_passwords` | The first 8 bytes of the SHA-1 hash of a breached password | The check of each new password |

## Layout

A bundle has three parts, in this sequence:

| Part | Size in bytes |
|---|---|
| Header | 128 |
| Data | The count multiplied by the record size |
| Signature | 64 |

Each integer is big-endian. Each integer is unsigned, except the creation time.

## Header

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 8 | Magic | The ASCII characters `OATHIDIB` |
| 8 | 2 | Format version | 1 |
| 10 | 2 | Header size | 128 |
| 12 | 2 | Record size | The size of one record in bytes. `breached_passwords`: 8. |
| 14 | 2 | Reserved | 0 |
| 16 | 32 | Type | The name of the type in ASCII (`a` to `z`, `0` to `9` and `_`). Zero bytes fill the remaining bytes. |
| 48 | 8 | Creation time | The seconds since 1970-01-01T00:00:00Z, as a signed integer |
| 56 | 8 | Count | The number of records. The value 0 is not valid. |
| 64 | 8 | Key ID | The first 8 bytes of the SHA-256 hash of the 32 bytes of the Ed25519 public key |
| 72 | 32 | Data hash | The SHA-256 hash of the data |
| 104 | 24 | Reserved | Zero bytes |

The logs and the commands show the key ID as 16 hexadecimal digits.

## Data of the type breached_passwords

- Each record is the first 8 bytes of the SHA-1 hash of the UTF-8 bytes of a
  password.
- The records are in ascending order as unsigned 64-bit integers.
- Each record occurs one time only. Two hashes with the same first 8 bytes give one
  record.

## Signature

The signature is an Ed25519 signature (RFC 8032) of the SHA-256 hash of the 128 bytes
of the header. The header contains the SHA-256 hash of the data. Thus the signature
covers the header and the data.

## Keys

| Key | Format |
|---|---|
| Private key | PEM block `PRIVATE KEY` (PKCS #8, RFC 8410) |
| Public key | PEM block `PUBLIC KEY` (PKIX, RFC 8410). A file can contain more than one public key. |

`oathid intel keygen` makes a key pair. The command
`openssl genpkey -algorithm ed25519` also makes a private key in this format, and
`openssl pkey -in <private key> -pubout` writes its public key.

## Examination by the server

The server does these steps for each bundle. If a step finds a problem, the bundle
does not load:

1. It reads the header. The magic, the format version, the header size and the
   reserved fields must have the values of this page. The server must know the type
   and its record size. The count must not be 0.
2. It makes sure that the file size is 128, plus the count multiplied by the record
   size, plus 64.
3. It finds the public keys with the key ID of the header. It makes sure that the
   signature of the header agrees with one of these keys.
4. It reads all the data. The SHA-256 hash of the data must be the data hash of the
   header. The records must be in ascending order.

After the examination, the server keeps the file open and an index of the records in
memory. The index divides the records into 2^20 ranges by the first 20 bits. A lookup
reads the range of the record from the file. If the range has more than 4,096 records,
the lookup first reads single records (a binary search). For 2 billion records, a
range has approximately 1,900 records: a lookup reads approximately 16 KB one time.
The check does one lookup for the typed form of the password and one for the NFKC
form, if the two forms are different.

## Size and false positives

A record keeps 64 bits of the 160 bits of the SHA-1 hash. Thus the hash of a password
that is not in the list can agree with a record. The rate of this false positive is
N / 2^64 for each lookup, where N is the number of records. A password with a
different NFKC form gets two lookups, thus two times the rate. A false positive only
refuses a password: the person selects a different password. A false positive never
accepts a password.

The size of a bundle is 192 + 8 × N bytes.

| Item | 1 billion hashes | 2 billion hashes |
|---|---|---|
| Size of the bundle | 8,000,000,192 bytes (approximately 7.5 GiB) | 16,000,000,192 bytes (approximately 14.9 GiB) |
| Index in the memory of the server | 8 MiB for each bundle | 8 MiB for each bundle |
| False-positive rate for each lookup | Approximately 5.4 × 10^-11: one refusal in approximately 18 billion passwords that are not in the list | Approximately 1.1 × 10^-10: one refusal in approximately 9 billion passwords that are not in the list |
