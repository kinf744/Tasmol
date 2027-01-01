package tunnel

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRenderPayloadKeepsLineOrder(t *testing.T) {
	tpl := "GET / HTTP/1.1[crlf]Host: [host][crlf]X-Test: 1[crlf][crlf]" +
		"GET /tieme HTTP/1.1[crlf]Host: loi.bhumbon.com[crlf]Connection: Upgrade[crlf][crlf]"
	want := "GET / HTTP/1.1\r\nHost: vlo4.kingom.ggff.net\r\nX-Test: 1\r\n\r\n" +
		"GET /tieme HTTP/1.1\r\nHost: loi.bhumbon.com\r\nConnection: Upgrade\r\n\r\n"
	got := renderPayload(tpl, "vlo4.kingom.ggff.net", "80", "", "")
	if got != want {
		t.Fatalf("payload reordonne ou modifie\nattendu: %q\nobtenu : %q", want, got)
	}
	if strings.Contains(got, "Connection: close") {
		t.Fatalf("Connection: close ne doit pas etre injecte dans un payload WebSocket: %q", got)
	}
}

func TestNormalizeLegacySSHPayload(t *testing.T) {
	legacy := "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf]Backend: x[crlf][crlf]"

	got, rewritten := normalizeLegacySSHPayload(legacy)
	if !rewritten {
		t.Fatal("le payload legacy Fast5 doit etre remplace")
	}
	if !strings.Contains(got, "Host: loi.bhumbon.com") || strings.Contains(got, "sg.ukgamehub.org") {
		t.Fatalf("payload de remplacement invalide: %q", got)
	}
	if !strings.HasPrefix(got, "GET / HTTP/1.1[crlf]FoxNews.com") {
		t.Fatalf("le payload de reference sshws doit etre conserve: %q", got)
	}

	if got, rewritten = normalizeLegacySSHPayload(legacy); !rewritten {
		t.Fatal("le payload legacy VIP doit etre remplace")
	}
	fast4 := "GET / HTTP/1.1[crlf]FoxNews.com;www.epicgames.com[crlf]Host: m.batch.com[crlf][crlf]GET / HTTP/1.1[crlf]Host: sg.ukgamehub.org[crlf][crlf]"
	if got, rewritten = normalizeLegacySSHPayload(fast4); rewritten || got != fast4 {
		t.Fatal("les payloads Fast3/Fast4 ne doivent pas etre modifies")
	}
	if got, rewritten = normalizeLegacySSHPayload(workingCloudFrontPayload); rewritten || got != workingCloudFrontPayload {
		t.Fatal("le payload de reference ne doit pas etre modifie")
	}
}

func TestReadSSHBannerWaitsForFullLineAndKeepsTrailingBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	first := "HTTP/1.1 301 Moved Permanently\r\nLocation: x\r\n\r\nSSH-2.0-Open"
	second := "SSH_9.6\r\n\x00\x00\x01\x2cTRAILING"
	go func() {
		defer server.Close()
		if _, err := server.Write([]byte(first)); err != nil {
			return
		}
		if _, err := server.Write([]byte(second)); err != nil {
			return
		}
	}()

	version, prefix, stream, err := readSSHBanner(client, 2*time.Second)
	if err != nil {
		t.Fatalf("readSSHBanner: %v", err)
	}
	if version != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("banniere incomplete: %q", version)
	}
	wantPrefix := "SSH-2.0-OpenSSH_9.6\r\n\x00\x00\x01\x2cTRAILING"
	if string(prefix) != wantPrefix {
		t.Fatalf("prefixe rejoue incorrect\nattendu: %q\nobtenu : %q", wantPrefix, prefix)
	}
	if !strings.Contains(string(stream), "301 Moved Permanently") {
		t.Fatalf("le flux complet doit garder la reponse HTTP: %q", stream)
	}

	conn := &sshVersionConn{Conn: client, prefix: append([]byte(nil), prefix...)}
	got := make([]byte, len(wantPrefix))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("lecture du prefixe via sshVersionConn: %v", err)
	}
	if string(got) != wantPrefix {
		t.Fatalf("octets apres banniere perdus\nattendu: %q\nobtenu : %q", wantPrefix, got)
	}
}
