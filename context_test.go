package netflow

import (
	"context"
	"net"
	"testing"
)

func TestClientAddrAbsentIsNil(t *testing.T) {
	if got := ClientAddr(context.Background()); got != nil {
		t.Errorf("ClientAddr(no client) = %v, want nil", got)
	}
}

func TestClientAddrReturnsTheAddrStored(t *testing.T) {
	want := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 5353}
	if got := ClientAddr(WithClientAddr(context.Background(), want)); got != want {
		t.Errorf("ClientAddr(WithClientAddr(ctx, %v)) = %#v, want the same *net.UDPAddr", want, got)
	}
}

func TestDomainAbsentIsEmpty(t *testing.T) {
	if got := Domain(context.Background()); got != "" {
		t.Errorf("Domain(no domain) = %q, want \"\"", got)
	}
	if got := Domain(WithDomain(context.Background(), "example.com")); got != "example.com" {
		t.Errorf("Domain(WithDomain(ctx, example.com)) = %q", got)
	}
}
