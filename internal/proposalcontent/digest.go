// Package proposalcontent defines the byte framing shared by public and private proposals.
package proposalcontent

import (
	"crypto/sha256"
	"fmt"
)

func Names() [4]string {
	return [4]string{"requirements.md", "design.md", "tasks.md", "proposed-content.md"}
}

// Digest distinguishes a missing file from a present, empty file.
func Digest(files map[string][]byte) string {
	hash := sha256.New()
	for _, name := range Names() {
		if data, present := files[name]; present {
			_, _ = fmt.Fprintf(hash, "%s\n%d\n", name, len(data))
			hash.Write(data)
		} else {
			_, _ = fmt.Fprintf(hash, "%s\n-\n", name)
		}
	}
	return fmt.Sprintf("sha256:%x", hash.Sum(nil))
}
