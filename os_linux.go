package main

import (
	"fmt"
)

const health = ""

func crypt(b []byte, _ bool) ([]byte, error) { return nil, errUnsafe }
func free(string) int64                      { return 0 }
func safeDir(string) bool                    { return false }
func scan(string) error                      { return errUnsafe }
func powershell(string, string) error        { return errUnsafe }
func reveal(string)                          {}
func open(u string)                          { fmt.Println(u) }
func lock()                                  {}
