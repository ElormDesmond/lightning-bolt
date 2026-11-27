package main

import (
	"fmt"
	"github.com/lightning-bolt/lightning-bolt/internal/engine"
)

func main() {
	h := engine.NewHasher()
	defer h.Close()

	hash, err := h.Hash("2568", "$y$j9T$LdB.w5Rba9YFwUgbCyBBc0")
	if err != nil {
		panic(err)
	}
	fmt.Println(hash)
}
