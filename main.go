package main

import (
	"log"
	"os"
)

func main() {
	if len(os.Args) == 3 {
		switch os.Args[1] {
		case "client":
			log.Fatal(runClient(os.Args[2]))
		case "server":
			log.Fatal(runServer(os.Args[2]))
		case "control":
			log.Fatal(runControl(os.Args[2]))
		}
	}
	log.Fatalf("usage: %s client|server|control CONFIG", os.Args[0])
}
