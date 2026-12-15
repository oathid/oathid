package connectors

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:      SMSConsole,
		CoreAPI: module.CoreAPIv1_2,
		New:     newSMSConsole,
		Name:    "Console (dev role)",
	})
}

// ErrDevOnly tells that the module operates only in the dev role.
var ErrDevOnly = errors.New("connectors: the module operates only in the dev role")

// newSMSConsole makes the module sms.console. It refuses to start outside the dev
// role: the serve roles never write a code to the standard output.
func newSMSConsole(c module.Context) (sms.Sender, error) {
	cfg, ok := c.Value(configKey{}).(Config)
	if !ok {
		return nil, errors.New("the core gave no configuration")
	}
	if !cfg.Dev {
		return nil, fmt.Errorf("%w: %s", ErrDevOnly, SMSConsole)
	}
	return &smsConsole{cfg: cfg}, nil
}

// smsConsole is the built-in module sms.console. It writes each SMS to the standard
// output, as the dev role does for an email without SMTP. It has no configuration
// for a tenant.
type smsConsole struct {
	cfg Config
	mu  sync.Mutex
}

func (s *smsConsole) Send(ctx context.Context, m sms.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := fmt.Fprintf(s.cfg.Out, "\n=== oathid dev SMS ===\nTo: %s\n\n%s\n=== code: %s ===\n\n", m.To, m.Text, codeFrom(ctx))
	return err
}
