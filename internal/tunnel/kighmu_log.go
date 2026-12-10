package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	kighmuMu   sync.Mutex
	kighmuPath string
	kighmuFile *os.File
)

// SetKighmuLogDir définit le répertoire dans lequel kighmu.txt sera écrit.
// Appelé depuis le code Java/Kotlin de l'application (via gomobile bind).
func SetKighmuLogDir(dir string) {
	kighmuMu.Lock()
	defer kighmuMu.Unlock()
	kighmuPath = ""
	if kighmuFile != nil {
		_ = kighmuFile.Close()
		kighmuFile = nil
	}
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return
	}
	kighmuPath = filepath.Join(dir, "kighmu.txt")
	f, err := os.OpenFile(kighmuPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err == nil {
		kighmuFile = f
		Append("=== kighmu log demarre ===")
	}
}

// Append écrit une ligne dans kighmu.txt (horodatage + message).
func Append(msg string) {
	kighmuMu.Lock()
	defer kighmuMu.Unlock()
	if kighmuFile == nil {
		// Fallback : essayer d'ecrire dans le repertoire de l'application.
		if kighmuPath == "" {
			home, herr := os.UserHomeDir()
			if herr == nil && home != "" {
				fb := filepath.Join(home, "kighmu.txt")
				if f, err := os.OpenFile(fb, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
					kighmuPath = fb
					kighmuFile = f
				}
			}
		}
		if kighmuFile == nil {
			return
		}
	}
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	line := msg
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, _ = fmt.Fprintf(kighmuFile, "%s  %s", ts, line)
}

// Close ferme le fichier kighmu.
func Close() {
	kighmuMu.Lock()
	defer kighmuMu.Unlock()
	if kighmuFile != nil {
		_ = kighmuFile.Close()
		kighmuFile = nil
	}
}
