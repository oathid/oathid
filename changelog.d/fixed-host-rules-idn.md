- OathID refuses a domain in Unicode when the IDNA rules refuse its ASCII form. The
  Admin API gives a field error. Before, the request could cause an internal error.
- OathID accepts a valid host name in Unicode that has more than 253 bytes in UTF-8
  and 253 bytes or less in ASCII.
