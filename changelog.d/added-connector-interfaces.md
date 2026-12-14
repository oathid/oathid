- The interface catalog has the connector interfaces `email.Sender/v1`,
  `sms.Sender/v1` and `social.Provider/v1`, with the core API version 1.1. The slot
  `email.sender` selects the email sender of a tenant, and the slot `sms.provider`
  selects its SMS gateway. Thus one server can send the messages of each tenant
  through a different connector.
- The built-in email module `email.smtp` contains the SMTP sender. Its behavior does
  not change: it sends through `OATHID_SMTP_URL`, and in the dev role without SMTP it
  writes each email to the standard output. The new module `sms.console` writes each
  SMS to the standard output, only in the dev role.
- The member `settings.module_config` of a tenant gives the configuration of the
  module of a slot. Each module gives a JSON Schema for its configuration, and the
  Admin API refuses a configuration that does not agree with it.
- An error of the SMTP server in the log of the worker contains only the status code,
  not the text of the reply. Thus the log does not contain the address of the
  recipient.
