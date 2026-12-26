package main

import (
	"crypto/md5"
	"crypto/tls"
	"os/exec"
)

func run(name string) {
	exec.Command("sh", "-c", "report "+name).Run()
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = md5.New()
}
