package sample

import "fmt"

// Greet returns a greeting for the given name.
func Greet(name string) string {
	msg := fmt.Sprintf("Hello, %s!", name)
	return msg
}

// Add returns the sum of two integers.
func Add(a, b int) int {
	return a + b
}
