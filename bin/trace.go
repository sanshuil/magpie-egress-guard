// trace.go: TLS trace probe using Go's crypto/tls, the same TLS stack as
// magpie itself. Some corporate proxies classify TLS ClientHello and send
// different clients out of different exits; using Go here makes the probe
// measure the line magpie actually takes, not Node's line.
//
// Input on stdin: JSON
//
//	{"host":"api.anthropic.com","path":"/cdn-cgi/trace","proxy":"127.0.0.1:7890",
//	 "controller":{"kind":"unix","path":"/path/to/verge-mihomo.sock"},"timeoutMs":8000}
//	or {"controller":{"kind":"http","url":"http://127.0.0.1:9090","secret":"..."}}
//
// Output on stdout: JSON
//
//	{"host":"...","ms":123,"status":200,"body":"...","chains":[...],
//	 "rule":"...","payload":"...","error":""}
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type request struct {
	Host       string          `json:"host"`
	Path       string          `json:"path"`
	Proxy      string          `json:"proxy"`
	Mihomo     string          `json:"mihomo"` // old name: a unix socket path
	Controller *controllerSpec `json:"controller"`
	Timeout    int             `json:"timeoutMs"`
}

// controllerSpec is a mihomo/clash external controller: a unix socket, or an
// HTTP endpoint with an optional bearer secret.
type controllerSpec struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

type response struct {
	Host    string   `json:"host"`
	MS      int64    `json:"ms"`
	Status  int      `json:"status"`
	Body    string   `json:"body"`
	Chains  []string `json:"chains"`
	Rule    string   `json:"rule"`
	Payload string   `json:"payload"`
	Error   string   `json:"error"`
	Port    int      `json:"localPort"`
}

type connResp struct {
	Connections []struct {
		Chains      []string `json:"chains"`
		Rule        string   `json:"rule"`
		RulePayload string   `json:"rulePayload"`
		Metadata    struct {
			Host       string `json:"host"`
			SourcePort string `json:"sourcePort"`
		} `json:"metadata"`
	} `json:"connections"`
}

func controllerClient(ctl *controllerSpec, legacySock string, timeout time.Duration) (*http.Client, string) {
	if ctl != nil && ctl.Kind == "http" && ctl.URL != "" {
		return &http.Client{Timeout: timeout}, strings.TrimRight(ctl.URL, "/")
	}
	sock := ""
	if ctl != nil && ctl.Path != "" {
		sock = ctl.Path
	} else {
		sock = legacySock
	}
	if sock == "" {
		return nil, ""
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", sock)
			},
		},
	}, "http://unix"
}

func lookupChain(ctl *controllerSpec, legacySock string, port int, host string, timeout time.Duration) ([]string, string, string) {
	if port <= 0 {
		return nil, "", ""
	}
	client, base := controllerClient(ctl, legacySock, timeout)
	if client == nil {
		return nil, "", ""
	}
	for i := 0; i < 4; i++ {
		req, err := http.NewRequest("GET", base+"/connections", nil)
		if err != nil {
			return nil, "", ""
		}
		if ctl != nil && ctl.Secret != "" {
			req.Header.Set("Authorization", "Bearer "+ctl.Secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", ""
		}
		var data connResp
		err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&data)
		resp.Body.Close()
		if err != nil {
			return nil, "", ""
		}
		for _, conn := range data.Connections {
			if conn.Metadata.SourcePort == fmt.Sprintf("%d", port) && (host == "" || conn.Metadata.Host == host) {
				return conn.Chains, conn.Rule, conn.RulePayload
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, "", ""
}

func tlsClient(c net.Conn, host string) *tls.Conn {
	return tls.Client(c, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
}

func main() {
	start := time.Now()
	in := request{Path: "/cdn-cgi/trace", Timeout: 8000}
	raw, err := io.ReadAll(os.Stdin)
	if err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &in)
	}
	if in.Host == "" {
		in.Host = "api.anthropic.com"
	}
	if in.Path == "" {
		in.Path = "/cdn-cgi/trace"
	}
	if in.Timeout <= 0 {
		in.Timeout = 8000
	}
	timeout := time.Duration(in.Timeout) * time.Millisecond
	out := response{Host: in.Host, Chains: []string{}}
	defer func() {
		out.MS = time.Since(start).Milliseconds()
		b, _ := json.Marshal(out)
		fmt.Println(string(b))
	}()

	var rawConn net.Conn
	if in.Proxy != "" {
		ph, pp, err := net.SplitHostPort(in.Proxy)
		if err != nil {
			out.Error = "bad proxy: " + err.Error()
			return
		}
		d := net.Dialer{Timeout: timeout}
		rawConn, err = d.Dial("tcp", net.JoinHostPort(ph, pp))
		if err != nil {
			out.Error = err.Error()
			return
		}
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
		fmt.Fprintf(rawConn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", in.Host, in.Host)
		r := bufio.NewReader(rawConn)
		status, err := r.ReadString('\n')
		if err != nil {
			rawConn.Close()
			out.Error = err.Error()
			return
		}
		if !strings.Contains(status, "200") {
			rawConn.Close()
			out.Error = "proxy CONNECT " + strings.TrimSpace(status)
			return
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
	} else {
		d := net.Dialer{Timeout: timeout}
		rawConn, err = d.Dial("tcp", net.JoinHostPort(in.Host, "443"))
		if err != nil {
			out.Error = err.Error()
			return
		}
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		out.Port = tc.LocalAddr().(*net.TCPAddr).Port
	}
	// Lookup the chain before TLS, while the connection is still open.
	if ch, rule, payload := lookupChain(in.Controller, in.Mihomo, out.Port, in.Host, timeout); len(ch) > 0 {
		out.Chains, out.Rule, out.Payload = ch, rule, payload
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tlsClient(rawConn, in.Host)
	if err := tlsConn.Handshake(); err != nil {
		rawConn.Close()
		out.Error = err.Error()
		return
	}
	fmt.Fprintf(tlsConn, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: magpie-egress-guard\r\nConnection: close\r\n\r\n", in.Path, in.Host)
	r := bufio.NewReader(tlsConn)
	status, err := r.ReadString('\n')
	if err != nil {
		tlsConn.Close()
		out.Error = err.Error()
		return
	}
	var code int
	fmt.Sscanf(status, "HTTP/1.1 %d", &code)
	if code == 0 {
		parts := strings.Fields(status)
		if len(parts) > 1 {
			fmt.Sscanf(parts[1], "%d", &code)
		}
	}
	out.Status = code
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	tlsConn.Close()
	if err != nil && len(b) == 0 {
		out.Error = err.Error()
		return
	}
	out.Body = string(b)
}
