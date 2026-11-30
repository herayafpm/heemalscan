//go:build !linux

package main

import "errors"

func run([]string) error { return errors.New("upgrade paket tersedia pada Ubuntu Linux") }
