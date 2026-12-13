package flowconn

// Plan 9 has no error numbers to tell a reset, a refusal or a host or network that cannot be reached by.
var resetErrnos, refusedErrnos, hostUnreachableErrnos, netUnreachableErrnos []error
