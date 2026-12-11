//go:build windows

package defaultroute

import "golang.org/x/sys/windows"

// openRouteEvents registers for route and IP interface changes (NotifyRouteChange2 and NotifyIpInterfaceChange).
// The hub opens it once per process, so the two callbacks made here are the only ones ever made.
func openRouteEvents() (routeEvents, error) {
	e := &windowsEvents{c: make(chan struct{}, 1)}
	// The OS calls back as callback(callerContext, row, notificationType); only the call itself matters here.
	cb := windows.NewCallback(func(_, _, _ uintptr) uintptr {
		e.notify()
		return 0
	})
	var routes, ifaces windows.Handle
	if err := windows.NotifyRouteChange2(windows.AF_UNSPEC, cb, nil, false, &routes); err != nil {
		return nil, err
	}
	// The process watches for as long as it runs, so the registrations are cancelled only when the second fails.
	if err := windows.NotifyIpInterfaceChange(windows.AF_UNSPEC, cb, nil, false, &ifaces); err != nil {
		windows.CancelMibChangeNotify2(routes)
		return nil, err
	}
	return e, nil
}

// windowsEvents turns the callbacks, which run on threads of the OS, into wakes; one pending wake stands for many callbacks.
type windowsEvents struct{ c chan struct{} }

func (e *windowsEvents) notify() {
	select {
	case e.c <- struct{}{}:
	default:
	}
}

func (e *windowsEvents) Wait() error {
	<-e.c
	return nil
}
