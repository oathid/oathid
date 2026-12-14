package flow

// The labels and messages of the second factor, the step-up and the settings flow.
// Each one has a key and the English default text of the flow contract.
var (
	lblTOTPCode        = label{Key: "field.totp_code", Text: "Code from the authenticator app"}
	lblContinue        = label{Key: "button.continue", Text: "Continue"}
	lblCancel          = label{Key: "button.cancel", Text: "Cancel"}
	lblBackToApp       = label{Key: "button.back_to_app", Text: "Back to the app"}
	lblEmailCode       = label{Key: "button.email_code", Text: "Email me a code"}
	lblSecurityKey     = label{Key: "button.security_key", Text: "Use a passkey or a security key"}
	lblPasskeyCreate   = label{Key: "button.passkey_create", Text: "Add a passkey"}
	lblRemove          = label{Key: "button.remove", Text: "Remove"}
	lblTOTPAdd         = label{Key: "button.totp_add", Text: "Add an authenticator app"}
	lblDone            = label{Key: "button.done", Text: "Done"}
	lblTOTPQR          = label{Key: "image.totp_qr", Text: "QR code with the key for the authenticator app"}
	lblTOTPSecret      = label{Key: "label.totp_secret", Text: "Setup key"}
	msgSecondFactor    = message{Key: "info.second_factor", Text: "Confirm the sign-in with a second method.", Type: "info"}
	msgStepUp          = message{Key: "info.step_up", Text: "Confirm that it is you to continue.", Type: "info"}
	msgACRUnavailable  = message{Key: "error.acr_unavailable", Text: "You cannot confirm the sign-in at the level that the app asks for. Add a passkey or an authenticator app in your account settings.", Type: "error"}
	msgCredentialAdded = message{Key: "success.credential_added", Text: "The credential is added.", Type: "success"}
	msgCredentialGone  = message{Key: "success.credential_removed", Text: "The credential is removed.", Type: "success"}
	msgLastMethod      = message{Key: "error.last_method", Text: "You cannot remove your last sign-in method.", Type: "error"}
)

// credentialText returns the text of a credential in the settings step. The key is
// info.credential, with the values in the context.
func credentialText(ctx map[string]any) *message {
	return &message{Key: "info.credential", Text: "{name}, added on {created_at}", Type: "info", Context: ctx}
}

// The labels and messages of the security keys and the recovery codes.
var (
	lblSecurityKeyCreate  = label{Key: "button.security_key_create", Text: "Add a security key"}
	lblRecoveryCodesNew   = label{Key: "button.recovery_codes_new", Text: "Make new recovery codes"}
	lblRecoveryCodesSaved = label{Key: "button.recovery_codes_saved", Text: "I saved the codes"}
	lblUseRecoveryCode    = label{Key: "button.use_recovery_code", Text: "Use a recovery code"}
	lblRecoveryCode       = label{Key: "field.recovery_code", Text: "Recovery code"}
	lblBack               = label{Key: "button.use_other_method", Text: "Use a different method"}
	msgRecoveryCodesShown = message{Key: "info.recovery_codes_shown", Text: "OathID showed the codes one time. If you did not save them, make new codes.", Type: "info"}
	msgRecoveryCodes      = message{Key: "info.recovery_codes", Text: "Keep these recovery codes in a safe place. Each code works one time.", Type: "info"}
)

// recoveryCodesLeftText returns the text of the number of unused recovery codes.
func recoveryCodesLeftText(count int) *message {
	return &message{Key: "info.recovery_codes_left", Text: "{count} recovery codes are left.", Type: "info", Context: map[string]any{"count": count}}
}
