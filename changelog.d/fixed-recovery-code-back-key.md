- The button `action` = `back` of the step `recovery_code` has its own message key
  `button.use_other_method` ("Use a different method"). Before this change, it used the
  key `button.back`, which UIs also use for a history "Back" button. A UI that translates
  `button.back` adds a text for the new key.
