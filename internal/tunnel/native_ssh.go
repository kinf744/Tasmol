package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"vpn-app/internal/config"
)

// dialFunc est le type de fonction utilisé pour etablir une connexion de
// relais SOCKS5. En mode SSH, elle enveloppe ssh.Client.Dial. En mode HTTP
// proxy (Orange Fast 3), elle appelle dialViaProxy pour chaque connexion.
type dialFunc func(network, addr string) (net.Conn, error)

func sshTLSRequested(cfg *config.TunnelConfig) bool {
	if advBool(cfg.Advanced, "ssh_tls", false) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(cfg.Transport.Security), "tls")
}

func tlsVersionRange(cfg *config.TunnelConfig) (minV, maxV uint16) {
	switch strings.TrimSpace(advStr(cfg.Advanced, "ssh_tls_version", "default")) {
	case "1.2", "tls1.2":
		return tls.VersionTLS12, tls.VersionTLS12
	case "1.3", "tls1.3":
		return tls.VersionTLS13, tls.VersionTLS13
	}
	return 0, 0
}

func wrapSSHConn(cfg *config.TunnelConfig, conn net.Conn, addr string) (net.Conn, error) {
	if !sshTLSRequested(cfg) {
		return conn, nil
	}
	sni := strings.TrimSpace(cfg.Server.SNI)
	if sni == "" {
		sni, _, _ = splitProxyAddr(addr)
	}
	minV, maxV := tlsVersionRange(cfg)
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         minV,
		MaxVersion:         maxV,
	})
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		Errorf("ssh", "TLS handshake (SNI=%s): %v", sni, err)
		return nil, fmt.Errorf("ssh TLS handshake: %w", err)
	}
	st := tlsConn.ConnectionState()
	Infof("ssh", "TLS established sni=%s version=0x%x cipher=0x%x alpn=%q",
		sni, st.Version, st.CipherSuite, st.NegotiatedProtocol)
	Tracef("[ssh] TLS wrap OK sni=%s", sni)
	return tlsConn, nil
}

// defaultPayloadUA est le User-Agent injecté à la place du jeton [ua]
// dans les payloads HTTP de type SSH PAYLOAD.
const defaultPayloadUA = "Mozilla/5.0 (Linux; Android 13; SM-S901B) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"

// Payload sshws de reference pour les fronts CloudFront Orange VIP / Fast 5 S.
// Les deux requetes leurres conservent le comportement de NPV/Dark Tunnel ;
// la derniere requete vise le Host qui route vers sshws et non vers la page
// de recharge Orange.
const (
	legacyCloudFrontSSHHost  = "sg.ukgamehub.org"
	workingCloudFrontPayload = "GET / HTTP/1.1[crlf]FoxNews.com[crlf]Host: m.batch.com[crlf][crlf]X / HTTP/1.1[crlf]bing.com[crlf]Host: [host][crlf][crlf]GET /tieme HTTP/1.1[crlf]Host: loi.bhumbon.com[crlf]Backend: crashlyticsreports-pa.googleapis.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-agent:[crlf][crlf]"
)

// normalizeLegacySSHPayload remplace les anciens payloads Fast 5 S / VIP qui
// contenaient encore "Host: sg.ukgamehub.org". Ce Host est route par le CDN
// vers une mauvaise origine (redirection recharge.orange.cm / 403) et ne
// produit jamais de banniere SSH. Les nouveaux profils serveur utilisent deja
// le payload de reference ; ceci couvre les profils deja enregistres sur les
// telephones sans obliger a re-telecharger la configuration.
func normalizeLegacySSHPayload(tpl, host string) (string, bool) {
	if tpl == "" {
		return tpl, false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "vlo4.kingom.ggff.net" && h != "52.85.193.74" {
		return tpl, false
	}
	if !strings.Contains(tpl, legacyCloudFrontSSHHost) {
		return tpl, false
	}
	return workingCloudFrontPayload, true
}

func sshDial(cfg *config.TunnelConfig, addr string) (*ssh.Client, dialFunc, net.Conn, error) {
	hasPass := cfg.Auth.Password != ""
	hasKey := strings.TrimSpace(cfg.Auth.PrivateKey) != ""
	hasPhrase := cfg.Auth.Passphrase != ""
	user := cfg.Auth.Username
	if advBool(cfg.Advanced, "hide_upass", false) {
		user = "\u2022\u2022\u2022\u2022"
	}
	Tracef("[ssh] dial begin addr=%s user=%q passwordSet=%v keySet=%v passphraseSet=%v proxy=%q payloadLen=%d",
		addr, user, hasPass, hasKey, hasPhrase,
		cfg.SSH.Proxy, len(cfg.SSH.Payload))

	sshStep("dial start protocol=%s target=%s user=%s", sshModeName(cfg), addr, user)
	sshResolveEndpoint(cfg.Server.Host)
	if sshTLSRequested(cfg) {
		sshStep("tls requested sni=%q version=%s",
			strings.TrimSpace(cfg.Server.SNI), advStr(cfg.Advanced, "ssh_tls_version", "default"))
	}
	auth := make([]ssh.AuthMethod, 0, 2)
	if hasPass {
		auth = append(auth, ssh.Password(cfg.Auth.Password))
	}
	if hasKey {
		var signer ssh.Signer
		var err error
		if hasPhrase {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cfg.Auth.PrivateKey), []byte(cfg.Auth.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.Auth.PrivateKey))
		}
		if err == nil {
			auth = append(auth, ssh.PublicKeys(signer))
			Tracef("[ssh] private key parsed OK")
			sshStep("private key parsed (passphrase=%v)", hasPhrase)
		} else {
			Errorf("ssh", "private key unparsable: %v", err)
			Infof("ssh", "  hint: cle PEM complete requise (BEGIN/END OPENSSH PRIVATE KEY)")
		}
	}
	if len(auth) == 0 {
		sshDiagError("auth", fmt.Errorf("no auth method (need auth.password or auth.private_key)"),
			"renseignez le mot de passe ou collez une cle privee dans Authentication")
		return nil, nil, nil, fmt.Errorf("ssh: no auth method (need auth.password or auth.private_key)")
	}
	sshStep("auth methods: password=%v private_key=%v", hasPass, hasKey)

	sshCfg := &ssh.ClientConfig{
		User:            cfg.Auth.Username,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,

		BannerCallback: func(message string) error {
			if advBool(cfg.Advanced, "remove_banner", false) {
				return nil
			}
			if m := cleanServerText(message, 300); m != "" {
				Journalf("ssh-banner", "%s", m)
			}
			return nil
		},
	}

	var client *ssh.Client
	var dialFn dialFunc
	var rawConn net.Conn
	var err error
	if strings.TrimSpace(cfg.SSH.Proxy) != "" {
		Journalf("ssh", "hop via HTTP proxy %s", cfg.SSH.Proxy)
		sshStep("step 1/3 proxy CONNECT via %s", cfg.SSH.Proxy)
		conn, err := dialViaProxy(cfg.SSH.Proxy, addr, cfg.SSH.Payload, proxyAuthHeader(cfg))
		if err != nil {
			sshDiagError("proxy CONNECT", err,
				"le proxy doit repondre 200/101 ; verifiez ip:port, identifiants et payload")
			return nil, nil, nil, fmt.Errorf("ssh proxy hop: %w", err)
		}
		sshStep("proxy CONNECT established, wrapping transport")
		rawConn = conn
		if conn, err = wrapSSHConn(cfg, conn, addr); err != nil {
			sshDiagError("tls wrap", err, "mode SSH-TLS : la cible doit parler TLS sur ce port")
			rawConn.Close()
			return nil, nil, nil, err
		}
		sshStep("step 2/3 ssh handshake over proxy")
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
		if err != nil {
			sshDiagError("ssh handshake via proxy", err, sshDialHints(cfg, err))
			conn.Close()
			rawConn.Close()
			return nil, nil, nil, err
		}
		Tracef("[ssh] handshake OK via proxy")
		sshStep("step 3/3 ssh session established (via proxy)")
		client = ssh.NewClient(c, chans, reqs)
		return client, dialFn, rawConn, nil
	} else {
		Tracef("[ssh] direct dial %s ...", addr)
		sshStep("step 1/3 tcp connect %s", addr)
		// Dialer avec port source local aleatoire pour eviter que le serveur
		// sshws ne corrèle les sessions par IP:port source.
		dialer := &net.Dialer{
			Timeout:   15 * time.Second,
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 0},
		}
		rawConn, err = dialer.Dial("tcp", addr)
		if err != nil {
			sshDiagError("tcp connect", err,
				"port incorrect, serveur arrete, ou port bloque par l'operateur")
			return nil, nil, nil, fmt.Errorf("ssh dial: %w", err)
		}
		sshStep("tcp connected (%s -> %s)", rawConn.LocalAddr(), rawConn.RemoteAddr())

		// SO_LINGER(0) : fermeture immediate (RST au lieu de FIN) pour que le
		// serveur sshws detecte la deconnexion sans attendre un timeout TCP.
		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0)
		}

		var conn net.Conn

		// Envoi du payload HTTP brut sur la connexion TCP (mode SSH + payload direct,
		// Orange Fast 3 : proxy vide, cible directe). Le serveur attend le payload
		// HTTP avant de passer en mode SSH.
		if p := strings.TrimSpace(cfg.SSH.Payload); p != "" {
			sshStep("step 1.5/3 send HTTP payload directly (%d bytes)", len(p))
			phost, pport, perr := splitProxyAddr(addr)
			if perr != nil {
				sshDiagError("bad proxy addr", perr, "")
				return nil, nil, nil, fmt.Errorf("bad proxy addr: %w", perr)
			}
			Journalf("ssh", "payload modele: %s", p)
			if normalized, rewritten := normalizeLegacySSHPayload(p, phost); rewritten {
				Journalf("ssh", "payload legacy '%s' detecte: remplacement par le payload sshws fonctionnel (Host loi.bhumbon.com)", legacyCloudFrontSSHHost)
				p = normalized
			}
			rendered := renderPayload(p, phost, pport, "", "")
			Journalf("ssh", "payload envoye (rendu, %d octets): %s", len(rendered), rendered)
			if _, err := io.WriteString(rawConn, rendered); err != nil {
				sshDiagError("payload send", err,
					"impossible d'envoyer le payload HTTP sur la connexion TCP")
				rawConn.Close()
				return nil, nil, nil, fmt.Errorf("ssh payload send: %w", err)
			}
			Journalf("ssh", "payload envoye avec succes (%d bytes)", len(rendered))

			// Lire toute la reponse HTTP du serveur (301, 403, 101, etc.)
			// jusqu'a trouver une banniere SSH "SSH-2.0-..." complete. Le
			// serveur peut envoyer plusieurs reponses HTTP consecutives avant
			// la banniere. Tous les octets deja recus apres la banniere sont
			// conserves pour le handshake SSH (sinon KEX_INIT est perdu).
			serverVersion, prefix, stream, bannerErr := readSSHBanner(rawConn, 10*time.Second)
			Journalf("ssh", "reponse HTTP lue, recherche SSH- dans le flux")
			if len(stream) > 0 {
				for _, line := range strings.Split(string(stream), "\r\n") {
					if strings.TrimSpace(line) != "" {
						Journalf("ssh", "flux serveur: %s", line)
					}
				}
				Journalf("ssh", "apercu reponse HTTP: %.200s", strings.ReplaceAll(string(stream), "\r\n", "|"))
			}

			if serverVersion == "" {
				sshDiagError("server version read", fmt.Errorf("no SSH banner found after HTTP response (last err: %v)", bannerErr),
					"le serveur n'a pas repondu avec une version SSH après le payload HTTP")
				rawConn.Close()
				return nil, nil, nil, fmt.Errorf("ssh server version read: no SSH banner after HTTP")
			}
			Journalf("ssh", "banniere SSH trouvee: %s", serverVersion)

			// Wrapper qui re-joue tous les octets lus a partir de la bannière
			// (bannière complète + octets suivants déjà bufferisés).
			conn = &sshVersionConn{
				Conn:   rawConn,
				prefix: prefix,
			}

			conn, err = wrapSSHConn(cfg, conn, addr)
			if err != nil {
				sshDiagError("tls wrap", err, "mode SSH-TLS : la cible doit parler TLS sur ce port")
				rawConn.Close()
				return nil, nil, nil, err
			}
			sshStep("step 2/3 ssh handshake")
			Journalf("ssh", "appel ssh.NewClientConn (envoi version client, echange de clés, auth)")
			c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
			if err != nil {
				sshDiagError("ssh handshake", err, sshDialHints(cfg, err))
				conn.Close()
				rawConn.Close()
				return nil, nil, nil, err
			}
			Tracef("[ssh] handshake OK")
			sshStep("step 3/3 ssh session established")
			client = ssh.NewClient(c, chans, reqs)
			Journalf("ssh", "session SSH etablie avec succes")
		} else {
			// Pas de payload : connexion SSH directe classique.
			conn, err = wrapSSHConn(cfg, rawConn, addr)
			if err != nil {
				sshDiagError("tls wrap", err, "mode SSH-TLS : la cible doit parler TLS sur ce port")
				rawConn.Close()
				return nil, nil, nil, err
			}
			sshStep("step 2/3 ssh handshake")
			Journalf("ssh", "appel ssh.NewClientConn (envoi version client, echange de clés, auth)")
			c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
			if err != nil {
				sshDiagError("ssh handshake", err, sshDialHints(cfg, err))
				conn.Close()
				rawConn.Close()
				return nil, nil, nil, err
			}
			Tracef("[ssh] handshake OK")
			sshStep("step 3/3 ssh session established")
			client = ssh.NewClient(c, chans, reqs)
			Journalf("ssh", "session SSH etablie avec succes")
		}

		if client != nil {
			if v := strings.TrimSpace(string(client.ServerVersion())); v != "" {
				if !advBool(cfg.Advanced, "remove_banner", false) {
					Journalf("ssh-banner", "server version: %s", v)
				}
			}
		}

		if client != nil && !advBool(cfg.Advanced, "remove_banner", false) {
			logServerMessage(client)
		}
	}
	return client, dialFn, rawConn, nil
}

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

func cleanServerText(s string, max int) string {
	s = ansiRe.ReplaceAllString(s, "")
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 32 && r != 127) {
			b.WriteRune(r)
		}
	}
	s = strings.TrimSpace(b.String())
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func logServerMessage(client *ssh.Client) {
	var sessPtr atomic.Pointer[ssh.Session]
	done := make(chan struct{})
	go func() {
		defer close(done)
		sess, err := client.NewSession()
		if err != nil {
			return
		}
		sessPtr.Store(sess)
		defer sess.Close()
		stdout, err := sess.StdoutPipe()
		if err != nil {
			return
		}
		if err := sess.Shell(); err != nil {
			return
		}
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 512)
		for len(buf) < 4096 {
			n, err := stdout.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
				if promptSeen(buf) {
					break
				}
			}
			if err != nil {
				break
			}
		}
		lines := 0
		for _, ln := range strings.Split(string(buf), "\n") {
			if lines >= 8 {
				break
			}
			if m := cleanServerText(ln, 200); m != "" && !isShellPrompt(m) {
				Journalf("ssh-message", "%s", m)
				lines++
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		if sess := sessPtr.Load(); sess != nil {
			_ = sess.Close()
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func promptSeen(buf []byte) bool {
	s := string(buf)
	i := strings.LastIndexByte(s, '\n')
	if i < 0 {
		i = 0
	} else {
		i++
	}
	last := strings.TrimRight(s[i:], " \t\r\n")
	return strings.HasSuffix(last, "$") || strings.HasSuffix(last, "#") || strings.HasSuffix(last, ">")
}

func isShellPrompt(line string) bool {
	t := strings.TrimSpace(line)
	if strings.Contains(t, "@") {
		return true
	}
	return strings.HasSuffix(t, "$") || strings.HasSuffix(t, "#")
}

func renderPayload(tpl, host, port, proxyHost, proxyPort string) string {
	p := tpl
	p = strings.ReplaceAll(p, "[CRLF]", "\r\n")
	p = strings.ReplaceAll(p, "[crlf]", "\r\n")
	p = strings.ReplaceAll(p, "[LF]", "\n")
	p = strings.ReplaceAll(p, "[lf]", "\n")
	p = strings.ReplaceAll(p, "[CR]", "\r")
	p = strings.ReplaceAll(p, "[cr]", "\r")
	p = strings.ReplaceAll(p, "[UA]", defaultPayloadUA)
	p = strings.ReplaceAll(p, "[ua]", defaultPayloadUA)
	p = strings.ReplaceAll(p, "[host_port]", host+":"+port)
	p = strings.ReplaceAll(p, "[HOST_PORT]", host+":"+port)
	p = strings.ReplaceAll(p, "[host]", host)
	p = strings.ReplaceAll(p, "[HOST]", host)
	p = strings.ReplaceAll(p, "[port]", port)
	p = strings.ReplaceAll(p, "[PORT]", port)
	p = strings.ReplaceAll(p, "[protocol]", "HTTP/1.1")
	p = strings.ReplaceAll(p, "[PROTOCOL]", "HTTP/1.1")
	p = strings.ReplaceAll(p, "[proxy_host]", proxyHost)
	p = strings.ReplaceAll(p, "[proxy_port]", proxyPort)
	p = strings.ReplaceAll(p, "[real_host]", host)
	p = strings.ReplaceAll(p, "[REAL_HOST]", host)

	// Tokens dynamiques : chaque appel a renderPayload genere une valeur
	// differente. Cela permet d'envoyer un payload HTTP unique a chaque
	// tentative de connexion, evitant que le serveur sshws ne fasse le lien
	// avec une ancienne session encore ouverte.
	p = strings.ReplaceAll(p, "[nonce]", strconv.FormatInt(time.Now().UnixNano(), 10))
	p = strings.ReplaceAll(p, "[ts]", strconv.FormatInt(time.Now().Unix(), 10))

	// Tokens aleatoires : generent des valeurs differentes a chaque appel
	// pour rendre le payload HTTP unique et eviter que le serveur sshws
	// ne corréle avec une ancienne session.
	p = strings.ReplaceAll(p, "[rand_uuid]", strconv.FormatInt(rand.Int64(), 10))
	p = strings.ReplaceAll(p, "[rand_header]", "X-Request-ID: "+strconv.FormatInt(rand.Int64(), 10))

	// Randomisation du User-Agent : chaque connexion utilise un UA different
	// pour eviter que le serveur ne fasse le lien par l entete UA.
	ua := randomUserAgent()
	p = strings.ReplaceAll(p, "[UA]", ua)
	p = strings.ReplaceAll(p, "[ua]", ua)

	// Ne jamais reordonner les lignes du payload : l'ordre des requetes HTTP
	// (requêtes leurres puis requete WebSocket vers sshws) fait partie du
	// protocole de fronting. Un melange casse la requete et le CDN repond
	// 302/400/403 sans jamais ouvrir le tunnel SSH.

	p = strings.ReplaceAll(p, "\\r\\n", "\r\n")
	p = strings.ReplaceAll(p, "\\r", "\r")
	p = strings.ReplaceAll(p, "\\n", "\n")

	return p
}

// randomUserAgent genere un User-Agent aleatoire a chaque appel.
func randomUserAgent() string {
	versions := []string{"119.0.0.0", "120.0.0.0", "121.0.0.0", "122.0.0.0"}
	models := []string{"SM-S901B", "SM-G991B", "SM-A525F", "Pixel 7", "Pixel 8"}
	android := []string{"12", "13", "14"}
	v := versions[rand.IntN(len(versions))]
	m := models[rand.IntN(len(models))]
	a := android[rand.IntN(len(android))]
	return "Mozilla/5.0 (Linux; Android " + a + "; " + m + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + v + " Mobile Safari/537.36"
}

func sendPayload(conn net.Conn, payload, raw string) error {
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "[split]") {
		parts := splitMarker(payload, "[split]")
		for i, part := range parts {
			if _, err := io.WriteString(conn, part); err != nil {
				return err
			}
			if i < len(parts)-1 {
				time.Sleep(30 * time.Millisecond)
			}
		}
		return nil
	}
	if strings.Contains(lower, "[delay]") {
		lines := strings.Split(payload, "\r\n")
		for i, line := range lines {
			data := line
			if i < len(lines)-1 {
				data += "\r\n"
			}
			if _, err := io.WriteString(conn, data); err != nil {
				return err
			}
			if i < len(lines)-1 {
				time.Sleep(20 * time.Millisecond)
			}
		}
		return nil
	}
	_, err := io.WriteString(conn, payload)
	return err
}

func splitMarker(s, marker string) []string {
	var out []string
	lower := strings.ToLower(s)
	lm := strings.ToLower(marker)
	for {
		i := strings.Index(lower, lm)
		if i < 0 {
			out = append(out, s)
			return out
		}
		out = append(out, s[:i])
		s = s[i+len(marker):]
		lower = lower[i+len(marker):]
	}
}

func isFullRequest(body string) bool {
	upper := strings.ToUpper(strings.TrimLeft(body, " \t\r\n"))
	for _, m := range []string{"CONNECT ", "GET ", "POST ", "HEAD ", "OPTIONS ", "PUT ", "DELETE ", "PATCH ", "TRACE "} {
		if strings.HasPrefix(upper, m) {
			return true
		}
	}
	return false
}

func proxyStatusCode(status string) int {
	parts := strings.Fields(status)
	if len(parts) < 2 {
		return 0
	}
	code, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0
	}
	return code
}

func proxyAuthHeader(cfg *config.TunnelConfig) string {
	user := strings.TrimSpace(advStr(cfg.Advanced, "proxy_user", ""))
	pass := advStr(cfg.Advanced, "proxy_pass", "")
	if user == "" {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func dialViaProxy(proxyAddr, addr, payloadTpl, authHeader string) (net.Conn, error) {
	Tracef("[ssh] proxy hop: proxy=%s target=%s payloadLen=%d", proxyAddr, addr, len(payloadTpl))
	proxyHost, proxyPort, err := splitProxyAddr(proxyAddr)
	if err != nil {
		Errorf("ssh", "bad proxy addr: %v", err)
		return nil, err
	}
	host, port, err := splitProxyAddr(addr)
	if err != nil {
		Errorf("ssh", "bad target addr: %v", err)
		return nil, err
	}
	if proxyHost == host && proxyPort == port {
		Tracef("[ssh] WARNING proxy == target (%s): the proxy would CONNECT to itself; check ssh.proxy vs server host/port", addr)
	}
	if strings.Contains(strings.ToLower(payloadTpl), "[delay") {
		Tracef("[ssh] note: [delay*] timing tokens stripped (sent continuously)")
	}

	conn, err := net.DialTimeout("tcp", proxyHost+":"+proxyPort, 15*time.Second)
	if err != nil {
		Errorf("ssh", "dial proxy %s:%s: %v (proxy unreachable: wrong IP/port, proxy down, or carrier-filtered)", proxyHost, proxyPort, err)
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}

	var req strings.Builder

	isConnect := strings.TrimSpace(payloadTpl) == ""
	if strings.TrimSpace(payloadTpl) != "" {
		if normalized, rewritten := normalizeLegacySSHPayload(payloadTpl, host); rewritten {
			Tracef("[ssh] legacy payload '%s' replaced by working sshws payload", legacyCloudFrontSSHHost)
			payloadTpl = normalized
		}
		body := renderPayload(payloadTpl, host, port, proxyHost, portOf(proxyAddr))
		if isFullRequest(body) {

			Tracef("[ssh] full-request payload, sent as-is (%d bytes)", len(body))
			req.WriteString(body)
			if !strings.HasSuffix(body, "\r\n") {
				req.WriteString("\r\n")
			}
			isConnect = strings.HasPrefix(strings.ToUpper(strings.TrimLeft(body, " \t\r\n")), "CONNECT ")
		} else {
			req.WriteString("CONNECT " + addr + " HTTP/1.1\r\n")
			req.WriteString("Host: " + addr + "\r\n")
			if body != "" {
				if !strings.HasSuffix(body, "\r\n") {
					body += "\r\n"
				}
				req.WriteString(body)
			}
			isConnect = true
		}
	} else {
		req.WriteString("CONNECT " + addr + " HTTP/1.1\r\n")
		req.WriteString("Host: " + addr + "\r\n")
		req.WriteString("Proxy-Connection: Keep-Alive\r\n")
	}
	if authHeader != "" && !strings.Contains(strings.ToLower(req.String()), "proxy-authorization") {
		req.WriteString("Proxy-Authorization: " + authHeader + "\r\n")
	}
	req.WriteString("\r\n")

	if lines := strings.Split(req.String(), "\r\n"); len(lines) > 0 {
		Tracef("[ssh] CONNECT request line: %s (+%d header/payload lines)", lines[0], len(lines)-1)
	}
	if err := sendPayload(conn, req.String(), payloadTpl); err != nil {
		Errorf("ssh", "proxy write: %v", err)
		conn.Close()
		return nil, fmt.Errorf("proxy write: %w", err)
	}

	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		Errorf("ssh", "proxy read: %v", err)
		conn.Close()
		return nil, fmt.Errorf("proxy read: %w", err)
	}
	Journalf("ssh", "proxy status: %s", strings.TrimSpace(status))
	code := proxyStatusCode(status)

	if code == 400 || code == 403 || code == 404 || code == 407 || code == 500 || code == 502 {
		conn.Close()
		return nil, fmt.Errorf("proxy error: %s", strings.TrimSpace(status))
	}
	if isConnect && code != 200 && code != 101 {
		conn.Close()
		return nil, fmt.Errorf("proxy refused: %s", strings.TrimSpace(status))
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}

	if reader.Buffered() > 0 {
		conn = &bufferedConn{Conn: conn, r: reader}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func splitProxyAddr(addr string) (host, port string, err error) {
	a := strings.TrimSpace(addr)

	if i := strings.Index(a, "://"); i >= 0 {
		a = a[i+3:]
	}
	if i := strings.Index(a, "/"); i >= 0 {
		a = a[:i]
	}
	host, port, err = net.SplitHostPort(a)
	if err != nil || host == "" || port == "" {
		return "", "", fmt.Errorf("invalid ip:port %q (expected proxy_ip:port)", addr)
	}
	return host, port, nil
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return ""
	}
	return port
}

func socksPortOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	port, _ := strconv.Atoi(p)
	return port
}

func hideUser(cfg *config.TunnelConfig, user string) string {
	if advBool(cfg.Advanced, "hide_upass", false) {
		return "••••"
	}
	return user
}

func serveSocks5(ctx context.Context, ln net.Listener, dial dialFunc) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		go handleSocks5(conn, dial)
	}
}

func handleSocks5(conn net.Conn, dial dialFunc) {
	defer conn.Close()

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		d := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, d); err != nil {
			return
		}
		host = string(d)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])

	target := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	remote, err := dial("tcp", target)
	if err != nil {
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

		Connf("ssh", "SOCKS5 -> %s refuse (%v) apres %s",
			target, err, time.Since(start).Round(time.Millisecond))
		return
	}
	defer remote.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	Tracef("[ssh] SOCKS5 relay %s open", target)

	relayTCP(conn, remote)
}

type NativeSSHTunnel struct {
	mu        sync.RWMutex
	config    *config.TunnelConfig
	status    Status
	stats     Stats
	client    *ssh.Client
	dialFn    dialFunc
	ln        net.Listener
	rawConn   net.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	startTime time.Time
	lastStop  time.Time
}

func NewNativeSSHTunnel(cfg *config.TunnelConfig) *NativeSSHTunnel {
	return &NativeSSHTunnel{config: cfg, status: StatusStopped}
}

func (t *NativeSSHTunnel) ID() string              { return t.config.ID }
func (t *NativeSSHTunnel) Name() string            { return t.config.Name }
func (t *NativeSSHTunnel) Type() config.TunnelType { return config.TunnelSSH }
func (t *NativeSSHTunnel) Status() Status {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}
func (t *NativeSSHTunnel) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.status == StatusRunning {
		t.stats.Uptime = int64(time.Since(t.startTime).Seconds())
	}
	return t.stats
}
func (t *NativeSSHTunnel) Config() *config.TunnelConfig { return t.config }

func (t *NativeSSHTunnel) socksAddr() string { return SocksAddr(t.config) }

func (t *NativeSSHTunnel) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	Tracef("[ssh] Start() begin status=%s name=%q id=%s", t.status, t.config.Name, t.config.ID)

	if t.status == StatusRunning {
		Tracef("[ssh] already running, skip")
		return nil
	}
	// Cooldown : si le tunnel vient d'etre arrete, attendre que le serveur
	// libere l'ancienne session SSH avant de tenter une nouvelle connexion.
	// Le serveur sshws garde l'ancienne session ouverte pendant plusieurs
	// secondes apres la deconnexion du client. Sans ce delai, toute
	// reconnexion immediate echoue car le serveur rejette le nouveau payload
	// HTTP sur une connexion encore liee a l'ancienne session.
	if !t.lastStop.IsZero() {
		elapsed := time.Since(t.lastStop)
		cooldown := 8 * time.Second
		if elapsed < cooldown {
			wait := cooldown - elapsed
			Infof("ssh", "cooldown actif : attente de %v avant nouvelle connexion", wait)
			time.Sleep(wait)
		}
	}
	logSSHProfile(t.config, "native (in-process SSH)", 0)
	Tracef("[ssh] ssh %q@%s:%d via proxy %q",
		hideUser(t.config, t.config.Auth.Username), t.config.Server.Host, t.config.Server.Port, t.config.SSH.Proxy)
	if t.config.Server.Host == "" || t.config.Auth.Username == "" {
		Errorf("ssh", "host or username empty")
		return fmt.Errorf("ssh: server.host and auth.username are required")
	}

	t.status = StatusStarting
	t.setError("")

	port := t.config.Server.Port
	if port == 0 {
		port = 22
	}
	// Retry avec backoff exponentiel : le serveur sshws peut garder l'ancienne
	// session ouverte quelques secondes. On retente avec un delai croissant.
	var (
		client *ssh.Client
		dialFn dialFunc
		sshErr error
	)
	for attempt := 1; attempt <= 3; attempt++ {
		if attempt > 1 {
			base := time.Duration(attempt) * 5 * time.Second
			jitter := time.Duration(rand.IntN(2000)) * time.Millisecond
			backoff := base + jitter
			Infof("ssh", "reconnexion tentative %d/3 apres %v", attempt, backoff)
			time.Sleep(backoff)
		}
		var c *ssh.Client
		var d dialFunc
		var r net.Conn
		c, d, r, sshErr = sshDial(t.config, net.JoinHostPort(t.config.Server.Host, strconv.Itoa(port)))
		if sshErr == nil {
			client = c
			dialFn = d
			t.rawConn = r
			break
		}
		Errorf("ssh", "sshDial tentative %d/3: %v", attempt, sshErr)
		if c != nil {
			c.Close()
		}
		if r != nil {
			r.Close()
		}
	}
	if sshErr != nil {
		t.status = StatusError
		t.setError(sshErr.Error())
		return fmt.Errorf("ssh dial failed after 3 attempts: %w", sshErr)
	}

	ClearLiveSocksAddr(t.config.ID)
	socksAddr, _, err := PickLiveSocksAddr(t.config)
	if err != nil {
		Errorf("ssh", "socks port: %v", err)
		if client != nil {
			client.Close()
		}
		t.status = StatusError
		t.setError(err.Error())
		return err
	}
	Tracef("[ssh] SOCKS picked %s", socksAddr)
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		Errorf("ssh", "socks listen %s: %v", socksAddr, err)
		ClearLiveSocksAddr(t.config.ID)
		if client != nil {
			client.Close()
		}
		t.status = StatusError
		t.setError(err.Error())
		return fmt.Errorf("socks listen failed: %w", err)
	}
	Tracef("[ssh] SOCKS listening on %s", socksAddr)
	Connf("ssh", "SOCKS5 ready on %s (protocol %s)", socksAddr, sshModeName(t.config))

	t.ctx, t.cancel = context.WithCancel(ctx)
	t.client = client
	t.dialFn = dialFn
	t.ln = ln

	var serveDial dialFunc
	if dialFn != nil {
		serveDial = dialFn
	} else if client != nil {
		serveDial = client.Dial
	} else {
		Errorf("ssh", "no dial function available")
		t.status = StatusError
		t.setError("no dial function available")
		return fmt.Errorf("ssh: no dial function available")
	}
	go serveSocks5(t.ctx, ln, serveDial)

	t.startTime = time.Now()
	t.status = StatusRunning
	Tracef("[ssh] RUNNING name=%q", t.config.Name)
	Connf("ssh", "tunnel %q RUNNING", t.config.Name)

	go t.monitor()
	return nil
}

func (t *NativeSSHTunnel) Stop(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.status == StatusStopped {
		return nil
	}
	Tracef("[ssh] Stop() name=%q", t.config.Name)
	logSSHStop(t.config, nil)
	t.status = StatusStopping
	if t.cancel != nil {
		t.cancel()
	}
	if t.ln != nil {
		t.ln.Close()
	}
	if t.client != nil {
		t.client.Close()
	}
	if t.rawConn != nil {
		// Fermeture TCP propre : shutdown(WRITE) pour envoyer un FIN au
		// serveur, lecture des donnees restantes, puis Close(). Cela force
		// le serveur sshws a detecter la fin de la session et a liberer
		// la ressource immediatement.
		if tcpConn, ok := t.rawConn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
			_ = tcpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			buf := make([]byte, 4096)
			for {
				n, _ := tcpConn.Read(buf)
				if n <= 0 {
					break
				}
			}
			_ = tcpConn.SetReadDeadline(time.Time{})
		}
		t.rawConn.Close()
		t.rawConn = nil
	}
	ClearLiveSocksAddr(t.config.ID)
	t.lastStop = time.Now()
	t.status = StatusStopped
	return nil
}

func (t *NativeSSHTunnel) Restart(ctx context.Context) error {
	if err := t.Stop(ctx); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	return t.Start(ctx)
}

func (t *NativeSSHTunnel) monitor() {
	if t.client != nil {
		t.client.Wait()
		Tracef("[ssh] connection closed (monitor)")
	} else {
		// Mode HTTP proxy (Orange Fast 3) : pas de ssh.Client, attendre l'annulation du contexte.
		<-t.ctx.Done()
		Tracef("[ssh] HTTP proxy tunnel closed (monitor)")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status == StatusRunning {
		t.status = StatusError
		t.setError("tunnel connection closed")

		Warnf("ssh", "session perdue (connexion fermee par le serveur ou le reseau) pour %q ;"+
			" les kept-alives ne sont pas configures, l'app tente un reconnexion via auto-follow",
			t.config.Name)
	} else {
		logSSHStop(t.config, nil)
	}
}

func (t *NativeSSHTunnel) setError(msg string) {
	t.stats.LastError = msg
	t.stats.UpdatedAt = time.Now()
}

type NativeSSHSlowDNSTunnel struct {
	mu         sync.RWMutex
	config     *config.TunnelConfig
	status     Status
	stats      Stats
	client     *ssh.Client
	dialFn     dialFunc
	ln         net.Listener
	slowdnscmd *exec.Cmd
	ctx        context.Context
	cancel     context.CancelFunc
	startTime  time.Time
}

func NewNativeSSHSlowDNSTunnel(cfg *config.TunnelConfig) *NativeSSHSlowDNSTunnel {
	return &NativeSSHSlowDNSTunnel{config: cfg, status: StatusStopped}
}

func (t *NativeSSHSlowDNSTunnel) ID() string              { return t.config.ID }
func (t *NativeSSHSlowDNSTunnel) Name() string            { return t.config.Name }
func (t *NativeSSHSlowDNSTunnel) Type() config.TunnelType { return config.TunnelSSHSlowDNS }
func (t *NativeSSHSlowDNSTunnel) Status() Status {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}
func (t *NativeSSHSlowDNSTunnel) Stats() Stats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.status == StatusRunning {
		t.stats.Uptime = int64(time.Since(t.startTime).Seconds())
	}
	return t.stats
}
func (t *NativeSSHSlowDNSTunnel) Config() *config.TunnelConfig { return t.config }

func (t *NativeSSHSlowDNSTunnel) fwdPort() int { return advInt(t.config.Advanced, "fwd_port", 2222) }
func (t *NativeSSHSlowDNSTunnel) socksAddr() string {
	return SocksAddr(t.config)
}
func (t *NativeSSHSlowDNSTunnel) resolver() string {
	if t.config.Server.DNSResolver != "" {
		return t.config.Server.DNSResolver
	}
	return advStr(t.config.Advanced, "dns_resolver", "8.8.8.8")
}
func (t *NativeSSHSlowDNSTunnel) nsDomain() string {
	if t.config.Server.Nameserver != "" {
		return t.config.Server.Nameserver
	}
	return t.config.Server.Hostname
}

func (t *NativeSSHSlowDNSTunnel) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	Tracef("[ssh-slowdns] Start() begin status=%s name=%q id=%s", t.status, t.config.Name, t.config.ID)

	if t.status == StatusRunning {
		Tracef("[ssh-slowdns] already running, skip")
		return nil
	}
	Journalf("ssh-slowdns", "slowdns ns=%q user=%q key=%d chars",
		t.nsDomain(), t.config.Auth.Username, len(strings.TrimSpace(t.config.Server.PublicKey)))
	logSSHProfile(t.config, "native SSH + dnstt (DNS tunnel)", 0)
	if t.nsDomain() == "" {
		sshDiagError("dnstt nameserver", fmt.Errorf("nameserver domain empty"),
			"renseignez le NS du serveur dnstt (ex. ns4.exemple.com)")
		return fmt.Errorf("slowdns nameserver domain is required (server.nameserver)")
	}
	if DnsttPubKey(t.config) == "" {
		sshDiagError("dnstt public key", fmt.Errorf("public key empty"),
			"cle publique du serveur dnstt requise (server.public_key)")
		return fmt.Errorf("slowdns server public key is required (server.public_key or advanced.slowdns_pubkey)")
	}
	if t.config.Auth.Username == "" {
		sshDiagError("ssh username", fmt.Errorf("username empty"), "renseignez l'utilisateur SSH")
		return fmt.Errorf("ssh username is required (auth.username)")
	}

	t.status = StatusStarting
	t.setError("")

	ctx, t.cancel = context.WithCancel(ctx)

	ClearLiveForward(t.config.ID)
	ClearLiveSocksAddr(t.config.ID)
	fwdPort, err := PickLiveForward(t.config, DefaultSSHSlowDNSFwdPort)
	if err != nil {
		Errorf("ssh-slowdns", "fwd port: %v", err)
		t.status = StatusError
		t.setError(err.Error())
		return err
	}

	Tracef("[ssh-slowdns] phase 1/2: dnstt forward :%d", fwdPort)
	Connf("ssh", "SlowDNS phase 1/2 : demarrage dnstt -> 127.0.0.1:%d (ns=%s resolver=%s)",
		fwdPort, DnsttDomain(t.config), DnsttResolver(t.config))
	t.mu.Unlock()
	dnsttCmd, err := StartDnstt(ctx, t.config, fwdPort)
	t.mu.Lock()

	if err != nil {
		sshDiagError("dnstt", err,
			"verifiez NS, cle publique, resolver et que le serveur dnstt repond")
		ClearLiveForward(t.config.ID)
		t.status = StatusError
		t.setError(err.Error())
		return err
	}
	t.slowdnscmd = dnsttCmd
	Tracef("[ssh-slowdns] phase 2/2: ssh dial through 127.0.0.1:%d", fwdPort)
	Connf("ssh", "SlowDNS phase 2/2 : handshake SSH via le forward DNS")
	sshClient, _, _, dialErr := sshDial(t.config, fmt.Sprintf("127.0.0.1:%d", fwdPort))
	if dialErr != nil {
		sshDiagError("ssh over SlowDNS", dialErr, sshDialHints(t.config, dialErr))
		t.slowdnscmd.Process.Kill()
		ClearLiveForward(t.config.ID)
		t.status = StatusError
		t.setError(dialErr.Error())
		return fmt.Errorf("ssh dial through SlowDNS failed: %w", dialErr)
	}

	socksAddr, _, err := PickLiveSocksAddr(t.config)
	if err != nil {
		Errorf("ssh-slowdns", "socks port: %v", err)
		if sshClient != nil {
			sshClient.Close()
		}
		t.slowdnscmd.Process.Kill()
		ClearLiveForward(t.config.ID)
		t.status = StatusError
		t.setError(err.Error())
		return err
	}
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		Errorf("ssh-slowdns", "socks listen %s: %v", socksAddr, err)
		ClearLiveSocksAddr(t.config.ID)
		if sshClient != nil {
			sshClient.Close()
		}
		t.slowdnscmd.Process.Kill()
		ClearLiveForward(t.config.ID)
		t.status = StatusError
		t.setError(err.Error())
		return fmt.Errorf("socks listen failed: %w", err)
	}
	Tracef("[ssh-slowdns] SOCKS listening on %s", socksAddr)

	t.ctx = ctx
	t.client = sshClient
	t.dialFn = nil
	t.ln = ln

	var serveDial dialFunc
	if sshClient != nil {
		serveDial = sshClient.Dial
	}
	go serveSocks5(t.ctx, ln, serveDial)

	t.startTime = time.Now()
	t.status = StatusRunning
	Tracef("[ssh-slowdns] RUNNING name=%q", t.config.Name)
	go t.monitor()
	return nil
}

func (t *NativeSSHSlowDNSTunnel) Stop(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.status == StatusStopped {
		return nil
	}
	Tracef("[ssh-slowdns] Stop() name=%q", t.config.Name)
	t.status = StatusStopping
	if t.cancel != nil {
		t.cancel()
	}
	if t.ln != nil {
		t.ln.Close()
	}
	if t.client != nil {
		t.client.Close()
	}
	if t.slowdnscmd != nil && t.slowdnscmd.Process != nil {
		t.slowdnscmd.Process.Kill()
		t.slowdnscmd.Wait()
		Tracef("[ssh-slowdns] slowdns reaped")
	}
	ClearLiveForward(t.config.ID)
	ClearLiveSocksAddr(t.config.ID)
	t.status = StatusStopped
	return nil
}

func (t *NativeSSHSlowDNSTunnel) Restart(ctx context.Context) error {
	if err := t.Stop(ctx); err != nil {
		return err
	}
	time.Sleep(500 * time.Millisecond)
	return t.Start(ctx)
}

func (t *NativeSSHSlowDNSTunnel) monitor() {
	if t.client != nil {
		t.client.Wait()
	}
	if t.slowdnscmd != nil {
		t.slowdnscmd.Wait()
	}
	Tracef("[ssh-slowdns] connection closed (monitor)")
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status == StatusRunning {
		t.status = StatusError
		t.setError("ssh/slowdns connection closed")

		if t.slowdnscmd != nil && t.slowdnscmd.ProcessState != nil {
			sshDiagError("dnstt", fmt.Errorf("process exited (%s)", t.slowdnscmd.ProcessState),
				"le forward DNS a coupe")
		} else {
			Warnf("ssh", "session SSH/DNS fermee pour %q (coupe reseau ou serveur)",
				t.config.Name)
		}
	} else {
		logSSHStop(t.config, nil)
	}
}

func (t *NativeSSHSlowDNSTunnel) setError(msg string) {
	t.stats.LastError = msg
	t.stats.UpdatedAt = time.Now()
}

// sshBannerConn re-joue une bannière SSH déjà lue sur la connexion brute,
// puis délègue les lectures/écritures à la connexion sous-jacente. Utile quand
// le payload HTTP a été envoyé avant le handshake SSH et que la bannière du
// serveur a déjà été consommée.
type sshBannerConn struct {
	net.Conn
	banner []byte
}

func (c *sshBannerConn) Read(b []byte) (int, error) {
	if len(c.banner) > 0 {
		n := copy(b, c.banner)
		c.banner = c.banner[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// readSSHBanner lit le flux brut apres l'envoi du payload HTTP jusqu'a une
// banniere SSH complete (terminee par '\n'). Il retourne:
//   - la version du serveur (sans CR/LF),
//   - le prefixe a rejouer au handshake (a partir de "SSH-" et incluant tous
//     les octets deja recus apres la banniere),
//   - le flux complet lu (pour le journal).
func readSSHBanner(conn net.Conn, timeout time.Duration) (version string, prefix []byte, stream []byte, err error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer conn.SetReadDeadline(time.Time{})
	}
	buf := make([]byte, 4096)
	for {
		n, readErr := conn.Read(buf)
		if n > 0 {
			stream = append(stream, buf[:n]...)
			Journalf("ssh", "lecture TCP: %d octets (total %d) apercu=%q",
				n, len(stream), string(buf[:min(n, 180)]))
			s := string(stream)
			if idx := strings.Index(s, "SSH-"); idx >= 0 {
				rest := s[idx:]
				if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
					version = strings.TrimSpace(rest[:nl])
					prefix = append([]byte(nil), stream[idx:]...)
					return version, prefix, stream, nil
				}
			}
		}
		if readErr != nil {
			Journalf("ssh", "lecture TCP terminee: %v (total %d octets)", readErr, len(stream))
			return "", nil, stream, readErr
		}
		if len(stream) > 65536 {
			return "", nil, stream, fmt.Errorf("SSH banner too large (%d bytes)", len(stream))
		}
	}
}

// sshVersionConn re-joue les octets deja lus sur la connexion brute (banniere
// SSH complete + eventuels octets suivants), puis delegue les lectures/ecritures
// a la connexion sous-jacente.
type sshVersionConn struct {
	net.Conn
	prefix      []byte
	versionSent bool
}

func (c *sshVersionConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

func (c *sshVersionConn) Write(b []byte) (int, error) {
	if !c.versionSent {
		c.versionSent = true
		Journalf("ssh", "envoi version client SSH: %s", strings.TrimSpace(string(b)))
	}
	return c.Conn.Write(b)
}
