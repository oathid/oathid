- The step `step_up` of the `settings` and `step_up` flows offers the password if the
  request must have only a recent sign-in. Thus a customer who has only a password can
  change the account after the maximum age. A request for `urn:oathid:aal2` does not
  offer the password. If the customer has a second factor, the password alone does not
  confirm a change in the `settings` flow.
