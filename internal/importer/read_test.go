package importer

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// collect reads the body with ReadLines and returns the lines and the batches.
func collect(t *testing.T, body io.Reader) ([]store.ImportLine, [][]store.ImportLine, int, error) {
	t.Helper()
	var lines []store.ImportLine
	var batches [][]store.ImportLine
	total, err := ReadLines(body, func(b []store.ImportLine) error {
		cp := make([]store.ImportLine, len(b))
		copy(cp, b)
		batches = append(batches, cp)
		lines = append(lines, cp...)
		return nil
	})
	return lines, batches, total, err
}

func TestReadLines(t *testing.T) {
	long := strings.Repeat("a", MaxLine+1)
	exact := strings.Repeat("b", MaxLine)
	body := "\xEF\xBB\xBF{\"a\":1}\r\n\n   \n{\"b\":2}\n" + long + "\n" + exact + "\r\n{\"c\":3}"
	lines, _, total, err := collect(t, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		n    int
		data string
		nil  bool
	}{{1, `{"a":1}`, false}, {4, `{"b":2}`, false}, {5, "", true}, {6, exact, false}, {7, `{"c":3}`, false}}
	if total != len(want) || len(lines) != len(want) {
		t.Fatalf("total %d, lines %d, want %d", total, len(lines), len(want))
	}
	for i, w := range want {
		l := lines[i]
		if l.Number != w.n || (l.Data == nil) != w.nil || string(l.Data) != w.data {
			t.Errorf("line %d: number %d, %d bytes, nil %v; want number %d, %d bytes", i, l.Number, len(l.Data), l.Data == nil, w.n, len(w.data))
		}
	}

	// A body that ends with "\n" has no extra line. An empty body has no line.
	for body, n := range map[string]int{"{}\n": 1, "{}\n{}\n": 2, "": 0, "\n\n": 0, "{}": 1} {
		_, _, total, err := collect(t, strings.NewReader(body))
		if err != nil || total != n {
			t.Errorf("body %q: total %d, error %v, want %d", body, total, err, n)
		}
	}
}

// lineSource makes a body of n lines without the full body in memory.
type lineSource struct {
	n, i int
	cur  []byte
}

func (s *lineSource) Read(p []byte) (int, error) {
	if len(s.cur) == 0 {
		if s.i >= s.n {
			return 0, io.EOF
		}
		s.i++
		s.cur = []byte(`{"traits":{"email":"person@example.com"},"identifiers":[]}` + "\n")
	}
	n := copy(p, s.cur)
	s.cur = s.cur[n:]
	return n, nil
}

// TestReadLinesBatches makes sure that ReadLines keeps only one batch in memory: no
// batch has more than batchLines lines or much more than batchBytes bytes.
func TestReadLinesBatches(t *testing.T) {
	const n = 20_000
	lines, batches, total, err := collect(t, &lineSource{n: n})
	if err != nil || total != n || len(lines) != n {
		t.Fatalf("total %d, lines %d, error %v", total, len(lines), err)
	}
	if len(batches) < n/batchLines {
		t.Fatalf("%d batches", len(batches))
	}
	for i, b := range batches {
		size := 0
		for _, l := range b {
			size += len(l.Data)
		}
		if len(b) > batchLines || size > batchBytes+MaxLine {
			t.Fatalf("batch %d: %d lines, %d bytes", i, len(b), size)
		}
	}
	// The batches of long lines flush by size.
	big := strings.Repeat(strings.Repeat("x", 512<<10)+"\n", 20)
	_, batches, _, err = collect(t, strings.NewReader(big))
	if err != nil || len(batches) < 2 {
		t.Fatalf("%d batches, error %v", len(batches), err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestReadLinesErrors(t *testing.T) {
	_, _, _, err := collect(t, io.MultiReader(strings.NewReader("{}\n"), failingReader{}))
	var re *ReadError
	if !errors.As(err, &re) {
		t.Fatalf("error %v, want a ReadError", err)
	}
	stop := errors.New("store error")
	_, err = ReadLines(bytes.NewReader([]byte("{}\n")), func([]store.ImportLine) error { return stop })
	if !errors.Is(err, stop) || errors.As(err, &re) {
		t.Fatalf("error %v, want the error of flush", err)
	}
}

// Batches keeps the limits of ReadLines: 500 lines or 4 MiB in one batch.
func TestBatches(t *testing.T) {
	lines := make([]store.ImportLine, 1203)
	for i := range lines {
		lines[i] = store.ImportLine{Number: i + 1, Data: []byte("{}")}
	}
	var sizes []int
	for _, b := range Batches(lines) {
		sizes = append(sizes, len(b))
	}
	if !slices.Equal(sizes, []int{500, 500, 203}) {
		t.Fatalf("batches %v", sizes)
	}
	big := []store.ImportLine{{Number: 1, Data: make([]byte, 3<<20)}, {Number: 2, Data: make([]byte, 2<<20)}, {Number: 3, Data: []byte("{}")}}
	sizes = nil
	for _, b := range Batches(big) {
		sizes = append(sizes, len(b))
	}
	if !slices.Equal(sizes, []int{2, 1}) {
		t.Fatalf("batches of large lines %v", sizes)
	}
	if got := Batches(nil); len(got) != 0 {
		t.Fatalf("batches of no lines %v", got)
	}
}
