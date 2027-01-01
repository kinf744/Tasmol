package vpnlib

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vpn-app/internal/config"
)

// BuildKighmuReport construit le rapport détaillé kighmu.txt à partir des
// tunnels de type SSH. Les informations sensibles (mot de passe, payload)
// sont affichées en clair.
func BuildKighmuReport(cfg *config.Config) string {
	var b strings.Builder

	b.WriteString("==========================================\n")
	b.WriteString("BORUM VPN - RAPPORT DÉTAILLÉ kighmu.txt\n")
	b.WriteString("==========================================\n")
	b.WriteString(fmt.Sprintf("Date/Heure : %s\n", time.Now().Format("2006-01-02 15:04:05")))
	b.WriteString("\n")

	for _, tc := range cfg.Tunnels {
		if tc.Type != config.TunnelSSH {
			continue
		}
		addr := tc.Server.Host
		port := tc.Server.Port
		user := tc.Auth.Username
		pass := tc.Auth.Password
		path := tc.Transport.Path
		payload := tc.SSH.Payload

		title := tc.Name
		if title == "" {
			title = tc.ID
		}
		b.WriteString("TUNNEL SSH - " + title + "\n")
		b.WriteString("------------------------------------\n")
		b.WriteString(fmt.Sprintf("  Type       : ssh (tcp)\n"))
		b.WriteString(fmt.Sprintf("  Adresse    : %s\n", addr))
		b.WriteString(fmt.Sprintf("  Port       : %d\n", port))
		b.WriteString(fmt.Sprintf("  Utilisateur: %s\n", user))
		b.WriteString(fmt.Sprintf("  Mot de passe: %s\n", pass))
		b.WriteString(fmt.Sprintf("  Path       : %s\n", path))
		b.WriteString(fmt.Sprintf("  Payload    : %s\n", payload))
		b.WriteString("\n")

		b.WriteString("CONNEXION TEST\n")
		b.WriteString("--------------\n")
		b.WriteString(fmt.Sprintf("  ssh %s@%s -p %d\n", user, addr, port))
		b.WriteString("  Payload à inclure dans la requête HTTP:\n")
		for _, line := range strings.Split(payload, "\n") {
			b.WriteString("    " + line + "\n")
		}
		b.WriteString("\n")

		b.WriteString("ETAPES DE CONNEXION\n")
		b.WriteString("-----------------\n")
		b.WriteString(fmt.Sprintf("  1. Connexion TCP vers %s:%d\n", addr, port))
		b.WriteString("  2. Envoi du payload HTTP personnalisé\n")
		b.WriteString("  3. Établissement du tunnel SSH\n")
		b.WriteString("  4. Plan de données démarré\n")
		b.WriteString("\n")

		b.WriteString("CONSEILS DEPANNAGE\n")
		b.WriteString("-----------------\n")
		b.WriteString("  - Si 'ECHEC' avec 'serveur injoignable' : vérifiez la connectivité réseau\n")
		b.WriteString("  - Si 'ECHEC' avec 'authentification échouée' : vérifiez user/mot de passe\n")
		b.WriteString("  - Si 'ECHEC' avec 'connexion refusée' : le serveur SSH peut être down\n")
		b.WriteString("==========================================\n")
		b.WriteString("\n")
	}
	return b.String()
}

// WriteKighmuReport écrit le rapport détaillé dans <outDir>/kighmu.txt.
func WriteKighmuReport(cfg *config.Config, outDir string) (string, error) {
	if outDir == "" {
		return "", errors.New("out_dir requis")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return "", err
	}
	report := BuildKighmuReport(cfg)
	path := filepath.Join(outDir, "kighmu.txt")
	if err := os.WriteFile(path, []byte(report), 0600); err != nil {
		return "", err
	}
	return path, nil
}

// WriteKighmuReport (méthode Controller) écrit le rapport pour la config du contrôleur.
// NOTE : doit être appelé avec c.mu tenu (comme depuis Start).
// Si le journal de session existe (c.logPath), son contenu est également
// ajouté au fichier kighmu.txt afin d'y inclure le détail en temps réel.
func (c *Controller) WriteKighmuReport() (string, error) {
	if c.cfgMgr == nil {
		return "", errors.New("no config manager")
	}
	cfg := c.cfgMgr.Get()
	if cfg == nil {
		return "", errors.New("no config")
	}
	if c.kighmuOutDir == "" {
		return "", errors.New("kighmu_out_dir requis")
	}
	path, err := WriteKighmuReport(cfg, c.kighmuOutDir)
	if err != nil {
		return "", err
	}
	if c.logPath != "" {
		if data, rerr := os.ReadFile(c.logPath); rerr == nil {
			f, oerr := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if oerr == nil {
				_, _ = f.Write(data)
				f.Close()
			}
		}
	}
	return path, nil
}
