- Sign-in links (the method `magic_link`). A tenant adds the method to the `sign_in` or
  `registration` flow definition. The email has a sign-in link and a code. The person
  can use one of them, one time. The device that continues the sign-in from the link
  gets the session. Mail security gateways can open the link: only the button of the
  link page of the UI (`POST /v1/links`) uses the token. An expired or used link gives
  `410 flow_expired` with `client_id` and `return_to` of the flow. In native mode, the
  email has the code only.
