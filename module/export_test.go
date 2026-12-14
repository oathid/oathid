package module

// Unregister removes a module from the registry. Tests use it to remove the modules
// that they register.
func Unregister(id string) {
	mu.Lock()
	delete(modules, id)
	mu.Unlock()
}

// DefineForTest adds an interface to the catalog and returns a function that removes
// it.
func DefineForTest[T any](info InterfaceInfo) (*Interface[T], func()) {
	i := define[T](info)
	return i, func() {
		catalogMu.Lock()
		delete(catalog, info.ID)
		catalogMu.Unlock()
	}
}

// VersionForTest returns a core API version that the core does not have. Tests use it
// for an interface of a newer core.
func VersionForTest(major, minor int) APIVersion { return APIVersion{major: major, minor: minor} }
