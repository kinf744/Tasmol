package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	kighmuFile   *os.File
	kighmuMu     sync.Mutex
	kighmuActive bool
)

func kighmuDownloadPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "/sdcard"
	}
	return filepath.Join(home, "Download", "kighmu.txt")
}

func kighmuWriteLine(line string) {
	if !kighmuActive {
		return
	}
	kighmuMu.Lock()
	defer kighmuMu.Unlock()
	if kighmuFile == nil {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(kighmuFile, "%s %s\n", ts, line)
	_ = kighmuFile.Sync()
}

// KighmuLogInit initialise l'ecriture des logs dans /sdcard/Download/kighmu.txt.
// Appelable depuis Java via gomobile bind.
func KighmuLogInit() string {
	kighmuMu.Lock()
	defer kighmuMu.Unlock()

	path := kighmuDownloadPath()
	dir := filepath.Dir(path)
	_ = os.MkdirAll(dir, 0755)

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Sprintf("kighmu init error: %v", err)
	}

	if kighmuFile != nil {
		_ = kighmuFile.Close()
	}
	kighmuFile = f
	kighmuActive = true

	// Rediriger tous les logs tunnel vers le fichier kighmu
	LogFunc = func(format string, args ...interface{}) {
		kighmuWriteLine(fmt.Sprintf(format, args...))
	}

	kighmuWriteLine("=== KIGHMU LOG DEMARRE ===")
	kighmuWriteLine("Chemin: " + path)
	kighmuWriteLine("Heure: " + time.Now().Format("2006-01-02 15:04:05"))
	return "kighmu log init OK: " + path
}

// KighmuLogStop arrete l'ecriture dans le fichier kighmu.txt
func KighmuLogStop() string {
	kighmuMu.Lock()
	defer kighmuMu.Unlock()

	if kighmuFile != nil {
		kighmuWriteLine("=== KIGHMU LOG ARRETE ===")
		_ = kighmuFile.Sync()
		_ = kighmuFile.Close()
		kighmuFile = nil
	}
	kighmuActive = false
	LogFunc = nil
	return "kighmu log stop OK"
}

// KighmuLogWrite ecrit une ligne personnalisee dans le fichier kighmu.txt
func KighmuLogWrite(msg string) string {
	kighmuWriteLine("KIGHMU: " + msg)
	return "ok"
}

// wrapLogFunc redirige DirectLog vers le fichier kighmu quand il est active
func kighmuWrapDirectLog() {
	if DirectLog != nil {
		orig := DirectLog
		DirectLog = func(line string) {
			kighmuWriteLine(line)
			orig(line)
		}
	}
}
