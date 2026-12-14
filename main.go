package main

import (
	"log"
	"os"
)

func main() {
	args := os.Args[1:]
	var err error
	switch {
	case len(args) == 1 && args[0] == "guard":
		err = guard(false)
	case len(args) == 2 && args[0] == "client":
		err = runClient(args[1])
	case len(args) == 2 && args[0] == "server":
		err = runServer(args[1])
	default:
		log.Fatalf("usage: %s guard | client CONFIG | server CONFIG", os.Args[0])
	}
	if err != nil {
		log.Fatal(err)
	}
}
