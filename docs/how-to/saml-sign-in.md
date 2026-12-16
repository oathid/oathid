# Add a SAML 2.0 identity provider

A connection of the type `saml` signs in a person through the SAML 2.0 identity
provider of an enterprise. Examples are Microsoft Entra ID, Okta and AD FS. OathID is
the service provider. The connection gives a button in the `sign_in` and
`registration` flows of the tenant, in browser mode, as each connection does (see
[Add social sign-in](social-sign-in.md)). The members `button` and `domains` also
apply (see [Add an enterprise provider through OpenID Connect](enterprise-sign-in.md)).
A SAML connection is for browser flows only: a native flow and the step `step_up`
have no node for it.

## Make a connection

1. Get the metadata of the identity provider: its URL, or the XML document.
2. Make the connection with the Admin API. Give `saml.idp_metadata_url` or
   `saml.idp_metadata_xml`, not the two:

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants/$TENANT/connections" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"type": "saml", "name": "Example Corp", "enabled": false,
          "saml": {"idp_metadata_url": "https://idp.example.com/metadata",
                   "entity_id": "https://idp.example.com/entity"},
          "mapping": {"email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                      "name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"}}'
   ```

   - `saml.entity_id` is the entity ID of the identity provider. With
     `idp_metadata_url`, it is necessary. With `idp_metadata_xml`, the document gives
     it if you do not give it.
   - OathID reads `idp_metadata_url` at the sign-in, and keeps the document for one
     hour. After a signature that the certificates of the document do not agree
     with, it reads the document again (a maximum of one time in 5 minutes). It uses
     `https` only, and refuses loopback, link-local and private addresses, as for
     each connection. The maximum size of the document is 1 MiB, and of
     `idp_metadata_xml` 256 KiB. The metadata of a large federation is not
     possible.
   - The metadata must have a single sign-on service with the HTTP-Redirect binding
     and a signing certificate.

3. Give the metadata of OathID to the identity provider. Give the URL
   `saml_metadata_url` of the response, or the document at that URL. The value is
   `{issuer}/v1/connections/{connection_id}/saml/metadata`. It is also the entity ID
   of OathID for the connection. The assertion consumer service is `callback_url`,
   with the HTTP-POST binding.
4. Enable the connection: `PATCH` with `{"enabled": true}`. A disabled connection
   also has metadata.

Each connection has its own key pair. OathID signs each AuthnRequest with it, and the
identity provider can encrypt the assertion with its certificate. The master key
encrypts the private key. No response of the API gives it.

## Configure the identity provider

- Sign the assertion. The metadata of OathID tells the identity provider to sign it
  (`WantAssertionsSigned`).
  OathID refuses an assertion without its own signature, also in a signed response.
  For some identity providers, for example Keycloak, set the signature of the
  assertion to on.
- Use SHA-256 or a stronger algorithm. OathID refuses SHA-1 signatures.
- Give a persistent NameID. The NameID is the subject of the account: the next
  sign-in with the same NameID uses the same identity. OathID refuses a transient
  NameID, because it changes at each sign-in.
- Do not use a NameID that can go to a different person. An example is an email
  address that the enterprise can give to a new employee. That person then signs
  in to the identity of the previous holder of the address.
- Give the attributes of the map `mapping` (trait to attribute name). An attribute
  with one value gives a string. An attribute with more than one value gives a list:
  the identity schema must accept a list for that trait.

## The checks

OathID accepts a response only for the AuthnRequest of the flow. It refuses these
responses with `error.connection_failed`, or with `403 forbidden` at the `POST`
callback:

- An IdP-initiated response, or a response with an incorrect `InResponseTo`
- An assertion without a signature, or with a signature that does not agree with the
  certificate of the metadata
- An expired assertion
- An assertion that OathID used before (a replay)
- An assertion for a different audience, recipient or destination, or from a
  different issuer

## Email trust

SAML 2.0 has no mark for a verified email address. `trust_email_verified` is `false`
by default for a SAML connection: the email address becomes an unverified identifier
with the source `connection`. Set it to `true` only for an identity provider that
gives only email addresses that the enterprise controls. Then the email address of
the assertion becomes a verified identifier. See the email trust rules in
[Add social sign-in](social-sign-in.md#email-trust).

A connection with accounts keeps its identity provider: an update cannot change
`saml.entity_id` (`400 validation_failed`, `not_permitted`). A new metadata URL or
document of the same identity provider is permitted, for example after a change of
its certificate.
