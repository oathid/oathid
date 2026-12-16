- The outbox worker stops a delivery after 30 seconds and records a failed attempt. An
  email or SMS module must stop `Send` when its context ends.
- If the OathID process stops unexpectedly, the outbox entries that its worker claimed
  are due again after 65 seconds or less.
- If the delivery of a message starts before the deletion of the identity, the message
  can go out up to 30 seconds after the deletion.
- Without `OATHID_SMTP_URL` outside the dev role, the worker examines each email that it
  keeps in the outbox again after 10 minutes. After a change of the configuration, the
  worker sends these emails in 10 minutes or less.
