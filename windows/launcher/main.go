//go:build windows

// Starts Hexad with the Java runtime that lies next to it. Built twice: as Hexad.exe without a console
// window, and as hexad-cli.exe for the command line.
package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// "yes" in the command line build, set through -ldflags.
var console string

func fail(text string) {
	if console == "yes" {
		os.Stderr.WriteString(text + "\r\n")
	} else {
		t, _ := syscall.UTF16PtrFromString(text)
		c, _ := syscall.UTF16PtrFromString("Hexad")
		const iconError = 0x10
		syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0,
			uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), iconError)
	}
	os.Exit(2)
}

func main() {
	self, err := os.Executable()
	if err != nil {
		fail("Hexad cannot find its own folder: " + err.Error())
	}
	dir := filepath.Dir(self)
	java := "javaw.exe"
	if console == "yes" {
		java = "java.exe"
	}
	args := os.Args[1:]
	if console == "yes" && len(args) == 0 {
		args = []string{"help"}
	}
	cmd := exec.Command(filepath.Join(dir, "runtime", "bin", java), "-jar", filepath.Join(dir, "app", "hexad.jar"))
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(strings.ToUpper(e), "=")
		// Settings meant for other Java programs must not change this one.
		if name != "JAVA_TOOL_OPTIONS" && name != "_JAVA_OPTIONS" && name != "JDK_JAVA_OPTIONS" && name != "HEXAD_ARGS" {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, "HEXAD_ARGS="+strings.Join(args, "\n"))
	if console != "yes" {
		if err := cmd.Start(); err != nil {
			fail("Hexad could not start. Unpack the whole folder or install it again.\n\n" + err.Error())
		}
		return
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fail("Hexad could not start: " + err.Error())
	}
}
