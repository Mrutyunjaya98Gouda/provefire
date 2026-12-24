package daily

import "io/fs"

// private: on Windows the file has the rights of its folder. The folder that
// ProveFire uses by itself is in the profile, which other accounts cannot read.
func private(fs.FileInfo) bool { return true }
