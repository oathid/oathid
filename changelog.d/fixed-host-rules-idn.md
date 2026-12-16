- OathID refuses a domain in Unicode when the IDNA rules refuse its ASCII form. The
  Admin API gives a field error. Before, the request could cause an internal error.
- OathID accepts a valid host name in Unicode that has more than 253 bytes in UTF-8
  and 253 bytes or less in ASCII. This applies to the Admin API and to the host rules.
- OathID refuses a host of more than 1024 bytes before the IDNA conversion.
- OathID refuses a host with two dots at the end in all forms. The Admin API gives
  the same case mapping for a domain in Unicode as a browser.
