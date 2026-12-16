- SAML 2.0 identity providers: a connection of the type `saml` signs in a person
  through the identity provider of an enterprise. OathID is the service provider. The
  connection reads the metadata of the identity provider from `saml.idp_metadata_url`
  or `saml.idp_metadata_xml`. `GET /v1/connections/{connection_id}/saml/metadata`
  gives the metadata of OathID for the connection. Each connection has its own key
  pair: OathID signs each AuthnRequest, and the identity provider can encrypt the
  assertion. The map `mapping` gives the traits from the attributes. A missing
  necessary trait gives the step `profile`.
- OathID accepts a SAML response only for the AuthnRequest of the flow: it refuses an
  IdP-initiated response and an incorrect `InResponseTo`. It also refuses an assertion
  without its own signature, a SHA-1 signature and an expired assertion. It refuses
  a replayed assertion and an assertion for a different audience or recipient. The
  email address of a SAML connection is an unverified identifier, except with
  `trust_email_verified`.
