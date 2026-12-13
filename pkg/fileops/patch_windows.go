//go:build windows

package fileops

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// fileID is always the same: what os.Stat gives doesn't tell a replaced file from the old one.
// Its size and time of change still do.
func fileID(os.FileInfo) uint64 { return 0 }

// hardLinks is not told by os.Stat either.
func hardLinks(os.FileInfo) uint64 { return 1 }

// keepAttributes gives a file that replaces another one its access control list. The owner
// becomes the account that the agent runs as.
func keepAttributes(file, old *os.File, _ os.FileInfo) error {
	what := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	rights, err := windows.GetNamedSecurityInfo(old.Name(), windows.SE_FILE_OBJECT, what)
	if err != nil {
		return fmt.Errorf("read the file's permissions: %w", err)
	}
	list, _, err := rights.DACL()
	if err != nil {
		return fmt.Errorf("read the file's permissions: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(file.Name(), windows.SE_FILE_OBJECT, what, nil, nil, list, nil); err != nil {
		return fmt.Errorf("keep the file's permissions: %w", err)
	}
	return nil
}

// syncDir does nothing: Windows can't sync a directory.
func syncDir(string) error { return nil }
