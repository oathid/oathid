package module

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/oathid/oathid/ext/audit"
	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/intelligence"
	"github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/ext/replication"
	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/ext/social"
)

// Interface is one interface of the catalog: an extension point with a version. T
// is its Go interface, for example keys.Driver. Only the core defines interfaces.
type Interface[T any] struct {
	info InterfaceInfo
}

// Info returns the catalog entry of the interface.
func (i *Interface[T]) Info() InterfaceInfo { return i.info }

// InterfaceInfo is the catalog entry of an interface.
type InterfaceInfo struct {
	// ID is the interface ID: the package, the Go interface and the version, for
	// example "keys.Driver/v1".
	ID string
	// Slot is the name of the tenant setting that selects a module for the
	// interface, for example "keys.driver". It is empty if a tenant cannot select a
	// module for the interface.
	Slot string
	// Builtin is the ID of the module of the core that implements the interface. A
	// tenant without a module for the slot uses it. It is empty if the core has no
	// module for the interface.
	Builtin string
	// Since is the core API version that added the interface.
	Since APIVersion
	// Deprecated is empty if the interface is current. If a new version replaces the
	// interface, Deprecated gives the new version and the release that removes the
	// interface. The Go interface then also has a "Deprecated:" comment.
	Deprecated string
}

// The interfaces of the catalog. An interface version does not change in a major
// release of OathID. A new version is a new variable. The previous version stays for
// one minor release, with the Deprecated text.
var (
	// KeyDriverV1 is keys.Driver/v1: the key driver keeps the private signing keys
	// of the tenants.
	KeyDriverV1 = define[keys.Driver](InterfaceInfo{
		ID: "keys.Driver/v1", Slot: SlotKeyDriver, Builtin: "keys.local", Since: CoreAPIv1_0,
	})
	// IntelligenceSourceV1 is intelligence.Source/v1: an intelligence source gives
	// data to the risk engine, for example an IP reputation list.
	IntelligenceSourceV1 = define[intelligence.Source](InterfaceInfo{
		ID: "intelligence.Source/v1", Since: CoreAPIv1_0,
	})
	// AuditSinkV1 is audit.Sink/v1: an audit sink sends the audit events to a
	// different system, for example a SIEM.
	AuditSinkV1 = define[audit.Sink](InterfaceInfo{
		ID: "audit.Sink/v1", Since: CoreAPIv1_0,
	})
	// ReplicatorV1 is replication.Replicator/v1: a replicator copies the data of an
	// install to its other sites.
	ReplicatorV1 = define[replication.Replicator](InterfaceInfo{
		ID: "replication.Replicator/v1", Since: CoreAPIv1_0,
	})
	// EmailSenderV1 is email.Sender/v1: an email sender sends the emails of a
	// tenant, for example through an SMTP server.
	EmailSenderV1 = define[email.Sender](InterfaceInfo{
		ID: "email.Sender/v1", Slot: SlotEmailSender, Builtin: "email.smtp", Since: CoreAPIv1_1,
	})
	// SMSSenderV1 is sms.Sender/v1: an SMS sender sends the text messages of a
	// tenant through an SMS gateway. The slot has no built-in module.
	SMSSenderV1 = define[sms.Sender](InterfaceInfo{
		ID: "sms.Sender/v1", Slot: SlotSMSProvider, Since: CoreAPIv1_1,
	})
	// SocialProviderV1 is social.Provider/v1: a provider module signs in a person
	// through a social or upstream identity provider. The type of a connection
	// selects the module, thus the interface has no slot.
	SocialProviderV1 = define[social.Provider](InterfaceInfo{
		ID: "social.Provider/v1", Since: CoreAPIv1_1,
	})
	// DirectoryV1 is directory.Directory/v1: a directory module reads the accounts
	// of a directory, for example LDAP or Active Directory, and does a check of the
	// password of an account. The slot has no built-in module.
	DirectoryV1 = define[directory.Directory](InterfaceInfo{
		ID: "directory.Directory/v1", Slot: SlotDirectory, Since: CoreAPIv1_4,
	})
)

// The slots: the members of settings.modules of a tenant.
const (
	// SlotKeyDriver selects the key driver of the tenant.
	SlotKeyDriver = "keys.driver"
	// SlotEmailSender selects the email sender of the tenant.
	SlotEmailSender = "email.sender"
	// SlotSMSProvider selects the SMS sender of the tenant.
	SlotSMSProvider = "sms.provider"
	// SlotDirectory selects the directory of the tenant.
	SlotDirectory = "directory"
)

var (
	catalogMu sync.RWMutex
	catalog   = map[string]InterfaceInfo{}
)

func define[T any](info InterfaceInfo) *Interface[T] {
	catalogMu.Lock()
	defer catalogMu.Unlock()
	if _, dup := catalog[info.ID]; dup {
		panic(fmt.Sprintf("module: the interface %s is already in the catalog", info.ID))
	}
	catalog[info.ID] = info
	return &Interface[T]{info: info}
}

// Interfaces returns the catalog in the sequence of the interface IDs.
func Interfaces() []InterfaceInfo {
	catalogMu.RLock()
	out := make([]InterfaceInfo, 0, len(catalog))
	for _, i := range catalog {
		out = append(out, i)
	}
	catalogMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LookupInterface returns the catalog entry of the interface with the ID.
func LookupInterface(id string) (InterfaceInfo, bool) {
	catalogMu.RLock()
	defer catalogMu.RUnlock()
	i, ok := catalog[id]
	return i, ok
}

// Slots returns the names of the slots in sequence.
func Slots() []string {
	seen := map[string]bool{}
	var out []string
	for _, i := range Interfaces() {
		if i.Slot != "" && !seen[i.Slot] {
			seen[i.Slot] = true
			out = append(out, i.Slot)
		}
	}
	sort.Strings(out)
	return out
}

// SlotInterfaces returns the IDs of the interfaces of the slot. During the change
// to a new interface version, a slot has two interfaces.
func SlotInterfaces(slot string) []string {
	var out []string
	for _, i := range Interfaces() {
		if slot != "" && i.Slot == slot {
			out = append(out, i.ID)
		}
	}
	return out
}

// Builtin returns the built-in module of the slot, or an empty string. If the slot
// has two interfaces, the built-in module of the interface that is not deprecated
// applies. If the two interfaces are not deprecated, the newest applies.
func Builtin(slot string) string {
	var best *InterfaceInfo
	for _, i := range Interfaces() {
		if slot == "" || i.Slot != slot || i.Builtin == "" {
			continue
		}
		switch {
		case best == nil,
			best.Deprecated != "" && i.Deprecated == "",
			(best.Deprecated == "") == (i.Deprecated == "") && interfaceVersion(i.ID) > interfaceVersion(best.ID):
			best = &i
		}
	}
	if best == nil {
		return ""
	}
	return best.Builtin
}

// interfaceVersion returns the version of an interface ID: 2 for "keys.Driver/v2".
func interfaceVersion(id string) int {
	_, v, _ := strings.Cut(id, "/v")
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// Selected returns the module ID of the slot in settings.modules of a tenant. If
// settings.modules has no module for the slot, it returns the built-in module.
func Selected(modules map[string]string, slot string) string {
	if id := modules[slot]; id != "" {
		return id
	}
	return Builtin(slot)
}

// Check tells if a tenant can select the module with the ID for the slot. It
// returns ErrUnknownSlot, ErrUnknownModule or ErrWrongInterface.
func Check(slot, id string) error {
	ifaces := SlotInterfaces(slot)
	if len(ifaces) == 0 {
		return fmt.Errorf("%w: %s", ErrUnknownSlot, slot)
	}
	e, ok := Get(id)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownModule, id)
	}
	for _, i := range ifaces {
		if e.Interface == i {
			return nil
		}
	}
	return fmt.Errorf("%w: the module %s implements %s, and the slot %s needs %v", ErrWrongInterface, id, e.Interface, slot, ifaces)
}
