//go:build !darwin && !linux

package signed

import "os"

func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
func syncDir(string) error      { return nil }
