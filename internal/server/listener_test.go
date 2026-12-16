package server

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

// TestListenerHeaderLimit: the listener refuses request headers that are larger than
// maxHeaderBytes, and it serves a request with smaller headers.
func TestListenerHeaderLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := listener("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	if srv.MaxHeaderBytes != 64<<10 || srv.ReadHeaderTimeout == 0 {
		t.Fatalf("listener: MaxHeaderBytes %d, ReadHeaderTimeout %s", srv.MaxHeaderBytes, srv.ReadHeaderTimeout)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	for _, c := range []struct {
		size int
		want int
	}{
		{32 << 10, http.StatusOK},
		{100 << 10, http.StatusRequestHeaderFieldsTooLarge},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
		req.Header.Set("X-Pad", strings.Repeat("a", c.size))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("headers of %d bytes: %v", c.size, err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Fatalf("headers of %d bytes: status %d, want %d", c.size, resp.StatusCode, c.want)
		}
	}
}
