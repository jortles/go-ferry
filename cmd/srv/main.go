// ferry-srv — file staging server (runs on Kali).
// Listens on HTTP, HTTPS, TCP, DNS, and ICMP simultaneously.
// All incoming files are stored in --dir (default: ./stage).
//
// Usage:
//   ferry-srv [flags]
//
// Flags:
//   --dir      staging directory (default: ./stage)
//   --lhost    listen address (default: 0.0.0.0)
//   --http     HTTP port  (default: 8080, 0 to disable)
//   --https    HTTPS port (default: 8443, 0 to disable)
//   --tcp      TCP port   (default: 9090, 0 to disable)
//   --dns      DNS port   (default: 5353, 0 to disable)
//   --icmp     enable ICMP listener (requires root)
//   --cert     TLS certificate file (auto-generated if empty)
//   --key      TLS key file

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"

	"go-ferry/internal/server"
)

func main() {
	var (
		dir    = flag.String("dir", "./stage", "Staging directory for transferred files")
		lhost  = flag.String("lhost", "0.0.0.0", "Listen address")
		httpP  = flag.Int("http", 8080, "HTTP port (0=disable)")
		httpsP = flag.Int("https", 8443, "HTTPS port (0=disable)")
		tcpP   = flag.Int("tcp", 9090, "TCP port (0=disable)")
		dnsP   = flag.Int("dns", 5353, "DNS port (0=disable)")
		icmpOn = flag.Bool("icmp", false, "Enable ICMP listener (requires root/cap_net_raw)")
		cert   = flag.String("cert", "", "TLS certificate PEM (auto-generated if empty)")
		key    = flag.String("key", "", "TLS key PEM (auto-generated if empty)")
	)
	flag.Parse()

	stage, err := server.NewStage(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] stage dir: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[*] Staging directory: %s\n", stage.Dir())

	addr := func(port int) string { return fmt.Sprintf("%s:%d", *lhost, port) }

	// HTTP
	if *httpP > 0 {
		srv := server.NewHTTPServer(addr(*httpP), false, "", "", stage)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				fmt.Fprintf(os.Stderr, "[-] HTTP: %v\n", err)
			}
		}()
	}

	// HTTPS
	if *httpsP > 0 {
		certFile, keyFile := *cert, *key
		if certFile == "" || keyFile == "" {
			certFile, keyFile, err = selfSignedCert()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[-] TLS cert gen: %v\n", err)
			} else {
				fmt.Println("  [HTTPS] using auto-generated self-signed certificate")
			}
		}
		if certFile != "" {
			srv := server.NewHTTPServer(addr(*httpsP), true, certFile, keyFile, stage)
			go func() {
				if err := srv.ListenAndServe(); err != nil {
					fmt.Fprintf(os.Stderr, "[-] HTTPS: %v\n", err)
				}
			}()
		}
	}

	// TCP
	if *tcpP > 0 {
		srv := server.NewTCPServer(addr(*tcpP), stage)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				fmt.Fprintf(os.Stderr, "[-] TCP: %v\n", err)
			}
		}()
	}

	// DNS
	if *dnsP > 0 {
		srv := server.NewDNSServer(addr(*dnsP), stage)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				fmt.Fprintf(os.Stderr, "[-] DNS: %v\n", err)
			}
		}()
	}

	// ICMP
	if *icmpOn {
		srv := server.NewICMPServer(stage)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				fmt.Fprintf(os.Stderr, "[-] ICMP: %v\n", err)
			}
		}()
	}

	fmt.Println("\n[*] ferry-srv ready. Waiting for connections...")
	fmt.Println("[*] Press Ctrl+C to stop.")
	select {}
}

// selfSignedCert generates a temporary self-signed cert, writes to temp files, returns paths.
func selfSignedCert() (certFile, keyFile string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ferry"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(8760 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("0.0.0.0")},
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}

	cf, err := os.CreateTemp("", "ferry-cert-*.pem")
	if err != nil {
		return "", "", err
	}
	pem.Encode(cf, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	cf.Close()

	kf, err := os.CreateTemp("", "ferry-key-*.pem")
	if err != nil {
		os.Remove(cf.Name())
		return "", "", err
	}
	pem.Encode(kf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})
	kf.Close()

	return cf.Name(), kf.Name(), nil
}
