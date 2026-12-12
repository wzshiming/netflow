package netflow

import "net"

// WrapFlow returns a flow that is f but for its Accept, which returns what
// accept returns for f. It is what a handler serving its flows with another
// one, a middleware, hands that one in place of each flow:
//
//	func Delayed(next netflow.Handler, d time.Duration) netflow.Handler {
//		return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
//			next.ServeFlow(ctx, netflow.WrapFlow(f, func(f netflow.Flow) (net.Conn, error) {
//				time.Sleep(d)
//				return f.Accept()
//			}))
//		})
//	}
//
// accept answers f, as [Flow.Accept] does: it may wait before it calls the
// Accept of f, return the conn of f wrapped, or fail without accepting f at
// all, which the flow then is not. A conn it wraps keeps the methods the
// handler looks for on that of f, as [Flow.Accept] lists them by network, and
// it closes the conn of f itself if it fails once f was accepted.
func WrapFlow(f Flow, accept func(Flow) (net.Conn, error)) Flow {
	return &wrappedFlow{Flow: f, accept: accept}
}

// wrappedFlow is a flow whose Accept is that of WrapFlow.
type wrappedFlow struct {
	Flow
	accept func(Flow) (net.Conn, error)
}

func (f *wrappedFlow) Accept() (net.Conn, error) { return f.accept(f.Flow) }
