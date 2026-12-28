//go:build !windows

package fileops

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// giveTo makes a file that root writes belong to the owner of another one. Anybody else can
// only write files of their own.
func giveTo(file *os.File, like os.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	want, ok := like.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the owner to give the file to is not known")
	}
	if err := file.Chown(int(want.Uid), int(want.Gid)); err != nil {
		return fmt.Errorf("give the file its owner: %w", err)
	}
	return nil
}
