package netflow

// A Logger prints the lines a capture or a handler logs, as a [*log.Logger]
// does: each line is passed to Println once, formatted and without its
// newline, as its only value.
//
// Give one of another log package, or one that sends the lines elsewhere, with
// an adapter:
//
//	logger := netflow.LoggerFunc(func(v ...any) {
//		slog.Info(fmt.Sprint(v...))
//	})
type Logger interface {
	Println(v ...any)
}

// The LoggerFunc type is an adapter to allow the use of ordinary functions as
// a [Logger]. If f is a function with the appropriate signature, LoggerFunc(f)
// is a Logger that calls f.
type LoggerFunc func(v ...any)

// Println calls f(v...).
func (f LoggerFunc) Println(v ...any) { f(v...) }
