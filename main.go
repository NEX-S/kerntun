package main

import (
	"log"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "guard" {
		if err := guard(false); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 {
		switch os.Args[1] {
		case "client":
			log.Fatal(runClient(os.Args[2]))
		case "server":
			log.Fatal(runServer(os.Args[2]))
		}
	}
	log.Fatalf("usage: %s client|server CONFIG", os.Args[0])
}
