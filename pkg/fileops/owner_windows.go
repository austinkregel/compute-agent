//go:build windows

package fileops

import "os"

// giveTo does nothing: a new file has the access list of its folder.
func giveTo(*os.File, os.FileInfo) error { return nil }
