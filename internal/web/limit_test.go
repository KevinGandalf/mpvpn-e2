package web

import (
	"net"
	"testing"
	"time"
)

// A device without a code cannot fill the receiver's memory with connections.
func TestConnectionsPerAddress(t *testing.T) {
	in, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &limited{Listener: in, open: map[string]int{}}
	defer l.Close()
	got := make(chan net.Conn, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			got <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp4", in.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	for range maxPerAddress + 5 {
		dial()
	}
	time.Sleep(200 * time.Millisecond)
	if len(got) != maxPerAddress {
		t.Fatalf("%d connections let in", len(got))
	}
	c := <-got
	c.Close()
	c.Close() // counts once
	dial()
	time.Sleep(200 * time.Millisecond)
	if len(got) != maxPerAddress {
		t.Fatalf("a freed place was not given again: %d", len(got))
	}
}
