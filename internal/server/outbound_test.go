package server

import (
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/storetest"
)

// An invalid OATHID_OUTBOUND_ALLOWED_NETWORKS stops the start with an error that
// names the variable.
func TestInvalidOutboundNetworksStopTheStart(t *testing.T) {
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	_, err := New(config.Config{Role: config.RoleAll, OutboundAllowedNetworks: "10.0.0.0/33"}, s, km)
	if err == nil || !strings.Contains(err.Error(), "OATHID_OUTBOUND_ALLOWED_NETWORKS") {
		t.Fatalf("error %v", err)
	}
}
