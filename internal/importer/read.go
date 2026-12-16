// Package importer runs the identity import jobs of issue #42 (record 0032, items 20,
// 43 and 48). The Admin API reads the NDJSON body with ReadLines and keeps the lines
// in the store. The Worker of the worker role makes the identities.
//
// No log line, no metric, no audit event and no job error contains a value of the
// file: no traits, no identifier and no hash.
package importer

import (
	"bufio"
	"bytes"
	"io"

	"github.com/oathid/oathid/internal/store"
)

// The limits of the body of an import.
const (
	// MaxBody is the maximum size of the body: 100 MiB.
	MaxBody = 100 << 20
	// MaxLine is the maximum length of one line, without its end. A longer line
	// gets the error line_too_long.
	MaxLine = 1 << 20
	// The lines go to the store in batches of this number of lines or of this
	// number of bytes. Thus the memory of one request does not depend on the
	// size of the body.
	batchLines = 500
	batchBytes = 4 << 20
)

// Batches divides lines into batches for the store, with the limits of ReadLines:
// batchLines lines or batchBytes bytes. Thus the memory of one statement does not
// depend on the number or the size of the lines.
func Batches(lines []store.ImportLine) [][]store.ImportLine {
	var out [][]store.ImportLine
	start, size := 0, 0
	for i, l := range lines {
		size += len(l.Data)
		if i+1-start >= batchLines || size >= batchBytes {
			out = append(out, lines[start:i+1])
			start, size = i+1, 0
		}
	}
	if start < len(lines) {
		out = append(out, lines[start:])
	}
	return out
}

// ReadError is an error of the reader of the body, for example a body that is larger
// than the limit (*http.MaxBytesError).
type ReadError struct{ Err error }

func (e *ReadError) Error() string { return "read the import body: " + e.Err.Error() }

func (e *ReadError) Unwrap() error { return e.Err }

// bom is the UTF-8 byte order mark. The first line can start with it.
var bom = []byte{0xEF, 0xBB, 0xBF}

// ReadLines reads the NDJSON body r as a stream and gives its lines to flush in
// batches. A line ends with "\n" or "\r\n". The line numbers start at 1. A line with
// only spaces gets no ImportLine, but it has a number. A line that is longer than
// MaxLine gets an ImportLine without data. ReadLines returns the number of
// ImportLines. An error of r is a *ReadError.
func ReadLines(r io.Reader, flush func([]store.ImportLine) error) (int, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var (
		batch []store.ImportLine
		size  int
		total int
		buf   []byte
	)
	for number := 1; ; number++ {
		line, tooLong, eof, err := readLine(br, buf[:0])
		if err != nil {
			return total, &ReadError{Err: err}
		}
		buf = line
		if number == 1 {
			line = bytes.TrimPrefix(line, bom)
		}
		if tooLong || len(bytes.TrimSpace(line)) > 0 {
			l := store.ImportLine{Number: number}
			if !tooLong {
				l.Data = bytes.Clone(line)
			}
			batch = append(batch, l)
			size += len(l.Data)
			total++
		}
		if len(batch) >= batchLines || size >= batchBytes || (eof && len(batch) > 0) {
			if err := flush(batch); err != nil {
				return total, err
			}
			batch, size = batch[:0], 0
		}
		if eof {
			return total, nil
		}
	}
}

// readLine reads one line into buf, without its end. If the line is longer than
// MaxLine, it reads the rest of the line without a copy. Then it returns tooLong.
// eof tells that the input has no more lines.
func readLine(br *bufio.Reader, buf []byte) (line []byte, tooLong, eof bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > MaxLine+2 {
				tooLong, buf = true, buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch err {
		case bufio.ErrBufferFull:
			continue
		case nil:
		case io.EOF:
			eof = true
		default:
			return nil, false, false, err
		}
		buf = bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
		if len(buf) > MaxLine {
			tooLong, buf = true, buf[:0]
		}
		return buf, tooLong, eof, nil
	}
}
