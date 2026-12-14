- With the flow type `logout`, the person confirms a sign-out. Only the end session
  endpoint starts it, in browser mode. `POST /v1/flows` refuses the type. The step
  `logout` has the buttons `action` = `logout` and `action` = `cancel`. After `logout`,
  the result is `signed_out`, and the response removes the session cookie. The cookie
  of a known device stays. `redirect_to` is the `post_logout_redirect_uri` of the
  request with `state`, if the client registered the URI, else `null`. After `cancel`,
  the result is `redirect` with `redirect_to` = `null`, and the session stays.
- The risk engine does not evaluate the submits of the `logout` flow. Thus a block of an
  address cannot stop a sign-out.
- The events `oathid.flow.completed` and `oathid.flow.failed` can have the `flow_type`
  value `logout`. In the event schema, the values of `flow_type` are the flow types of
  the Flow API.
