//go:build !darwin && !linux && !windows

package defaultroute

// openRouteEvents is nil where route changes cannot be watched.
var openRouteEvents func() (routeEvents, error)
