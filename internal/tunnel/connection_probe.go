package tunnel

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"
)

type ProbeAction int

const (
	ProbeActionRetry ProbeAction = iota
	ProbeActionAccept
	ProbeActionAbort
)

type ProbeConfig struct {
	MaxRetries  int
	BaseDelay   time.Duration
	MaxDelay    time.Duration
	RetryCodes  map[int]struct{}
	AcceptCodes map[int]struct{}
	Timeout     time.Duration
	UseTLS      bool
}

func DefaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		MaxRetries: 10,
		BaseDelay:  500 * time.Millisecond,
		MaxDelay:   30 * time.Second,
		RetryCodes: map[int]struct{}{
			500: {},
			502: {},
			503: {},
			504: {},
			302: {},
		},
		AcceptCodes: map[int]struct{}{
			200: {},
			301: {},
			403: {},
			101: {},
		},
		Timeout:  15 * time.Second,
		UseTLS:   false,
	}
}

func ClassifyHTTP(code int, cfg ProbeConfig) ProbeAction {
	if _, ok := cfg.AcceptCodes[code]; ok {
		return ProbeActionAccept
	}
	if _, ok := cfg.RetryCodes[code]; ok {
		return ProbeActionRetry
	}
	return ProbeActionAbort
}

func probeBackoff(attempt int, cfg ProbeConfig) time.Duration {
	delay := cfg.BaseDelay * time.Duration(1<<uint(attempt))
	if delay > cfg.MaxDelay {
		delay = cfg.MaxDelay
	}
	jitter := time.Duration(rand.Int63n(int64(delay) / 2))
	return delay + jitter
}

// DialHTTPProbe ouvre une connexion TCP (ou TLS) vers address, envoie une
// requête HTTP GET brute, lit le code de statut de la réponse et applique
// la logique Dark Tunnel :
//   - codes acceptés (200, 301, 403, 101) -> la connexion est retournée
//   - codes de retry (500, 502, 503, 504, 302) -> nouvelle tentative avec backoff exponentiel
//   - tout autre code -> abandon
func DialHTTPProbe(network, address string, cfg ProbeConfig) (net.Conn, error) {
	var lastErr error

	for attempt := 0; attempt < cfg.MaxRetries; attempt++ {
		var conn net.Conn
		var err error

		if cfg.UseTLS {
			conn, err = tls.Dial(network, address, &tls.Config{InsecureSkipVerify: true})
		} else {
			dialer := &net.Dialer{Timeout: cfg.Timeout}
			conn, err = dialer.Dial(network, address)
		}
		if err != nil {
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		conn.SetDeadline(time.Now().Add(cfg.Timeout))

		// Requête HTTP GET brute (pas d'http.Client pour éviter tout problème de transport)
		req := fmt.Sprintf(
			"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: DarkTunnel/1.0\r\nConnection: close\r\n\r\n",
			address,
		)
		if _, err := conn.Write([]byte(req)); err != nil {
			conn.Close()
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		// Lecture de la ligne de statut : "HTTP/1.1 200 OK"
		reader := bufio.NewReader(conn)
		statusLine, err := reader.ReadString('\n')
		if err != nil {
			conn.Close()
			lastErr = err
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		parts := strings.Fields(statusLine)
		if len(parts) < 2 {
			conn.Close()
			lastErr = fmt.Errorf("ligne de statut HTTP invalide : %s", strings.TrimSpace(statusLine))
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		code, err := strconv.Atoi(parts[1])
		if err != nil {
			conn.Close()
			lastErr = fmt.Errorf("code de statut HTTP invalide : %s", parts[1])
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		}

		switch action := ClassifyHTTP(code, cfg); action {
		case ProbeActionAccept:
			// Réinitialiser le deadline pour que l'appelant puisse utiliser la connexion
			conn.SetDeadline(time.Time{})
			return conn, nil
		case ProbeActionRetry:
			conn.Close()
			time.Sleep(probeBackoff(attempt, cfg))
			continue
		case ProbeActionAbort:
			conn.Close()
			return nil, &ProbeError{Code: code, Message: "connexion refusée par le probe"}
		}
	}

	return nil, &ProbeError{Code: 0, Message: "nombre maximal de tentatives dépassé", Err: lastErr}
}

type ProbeError struct {
	Code    int
	Message string
	Err     error
}

func (e *ProbeError) Error() string {
	if e.Err != nil {
		return e.Message + ": " + e.Err.Error()
	}
	return e.Message
}

func (e *ProbeError) Unwrap() error { return e.Err }
