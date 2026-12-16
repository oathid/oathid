- The public and admin listeners refuse a request if its request line and headers
  are larger than 68 KiB. This is the limit of 64 KiB and a buffer of 4 KiB in Go.
  The status is `431`. Before this change, the limit was approximately 1 MiB. A
  client with very large headers, for example many large cookies, gets `431`.
- The public and admin listeners close a keep-alive connection after 120 seconds
  without a request. Before this change, such a connection stayed open. A proxy with
  a longer keep-alive time can send a request on a connection that OathID closes.
  Set the keep-alive time of the proxy to less than 120 seconds.
