package oidc

// SetTestHook sets the hook that runs at the named stages of a token issue, for
// example "refresh.locked". It returns a function that removes the hook. Only
// tests call it.
func SetTestHook(f func(stage string)) func() {
	testHook.Store(&f)
	return func() { testHook.Store(nil) }
}
