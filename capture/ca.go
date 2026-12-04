package capture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// CertAuthority is a locally generated root CA used only for TLS
// interception. It never touches the system trust store on its own: the
// operator must explicitly install the exported certificate, which is why
// EnableMITM is opt-in and InstallGuide prints the platform steps.
type CertAuthority struct {
	mu      sync.Mutex
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	leaves  map[string]*tls.Certificate
}

const (
	caCertFile = "proxyware-ca.pem"
	caKeyFile  = "proxyware-ca-key.pem"
)

// NewCertAuthority loads the CA from dir or creates one on first use. The
// private key is written with 0600 and the directory with 0700; a world
// readable key would let anyone on the machine mint certificates.
func NewCertAuthority(dir string) (*CertAuthority, error) {
	if dir == "" {
		return nil, fmt.Errorf("CA 目录不能为空")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("创建 CA 目录失败: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("收紧 CA 目录权限失败: %w", err)
	}
	ca := &CertAuthority{dir: dir, leaves: make(map[string]*tls.Certificate)}
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if os.IsNotExist(certErr) || os.IsNotExist(keyErr) {
		if err := ca.generate(certPath, keyPath); err != nil {
			return nil, err
		}
		return ca, nil
	}
	if certErr != nil {
		return nil, fmt.Errorf("读取 CA 证书失败: %w", certErr)
	}
	if keyErr != nil {
		return nil, fmt.Errorf("读取 CA 私钥失败: %w", keyErr)
	}
	if err := ca.load(certPEM, keyPEM); err != nil {
		return nil, err
	}
	return ca, nil
}

func (c *CertAuthority) generate(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("生成 CA 密钥失败: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("生成序列号失败: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Proxyware Local CA",
			Organization: []string{"Proxyware"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(3, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("签发 CA 证书失败: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("编码 CA 私钥失败: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := atomicWriteFile(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("写入 CA 私钥失败: %w", err)
	}
	if err := atomicWriteFile(certPath, certPEM, 0644); err != nil {
		return fmt.Errorf("写入 CA 证书失败: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("解析新 CA 证书失败: %w", err)
	}
	c.mu.Lock()
	c.cert, c.key, c.certPEM = parsed, key, certPEM
	c.mu.Unlock()
	return nil
}

func (c *CertAuthority) load(certPEM, keyPEM []byte) error {
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		return fmt.Errorf("CA 文件不是有效的 PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("解析 CA 证书失败: %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("解析 CA 私钥失败: %w", err)
	}
	if !cert.IsCA {
		return fmt.Errorf("CA 证书缺少 CA 标记")
	}
	c.mu.Lock()
	c.cert, c.key, c.certPEM = cert, key, certPEM
	c.mu.Unlock()
	return nil
}

// CACertPEM returns the certificate an operator must install to trust the
// intercepted connections.
func (c *CertAuthority) CACertPEM() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.certPEM...)
}

// CAPath is the file clients should import into their trust store.
func (c *CertAuthority) CAPath() string {
	return filepath.Join(c.dir, caCertFile)
}

// Fingerprint is the SHA-256 digest of the CA certificate, shown so the
// operator can verify they are trusting the right file.
func (c *CertAuthority) Fingerprint() string {
	c.mu.Lock()
	der := c.cert.Raw
	c.mu.Unlock()
	sum := sha256.Sum256(der)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, strings.ToUpper(hex.EncodeToString([]byte{b})))
	}
	return strings.Join(parts, ":")
}

// CertificateFor mints (or reuses) a leaf certificate for one host. The cache
// is keyed by the bare hostname so a keep-alive tunnel with many SNI values
// does not re-sign on every request.
func (c *CertAuthority) CertificateFor(authority string) (*tls.Certificate, error) {
	host := hostOnly(authority)
	if host == "" {
		return nil, fmt.Errorf("空的证书主机名")
	}
	c.mu.Lock()
	if leaf, ok := c.leaves[host]; ok {
		c.mu.Unlock()
		return leaf, nil
	}
	caCert, caKey, caPEM := c.cert, c.key, c.certPEM
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"Proxyware"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("签发 %s 的证书失败: %w", host, err)
	}
	leafDER := der
	leaf := &tls.Certificate{
		Certificate: [][]byte{leafDER, pemDER(caPEM)},
		PrivateKey:  key,
	}
	if parsed, err := x509.ParseCertificate(leafDER); err == nil {
		leaf.Leaf = parsed
	}
	c.mu.Lock()
	c.leaves[host] = leaf
	c.mu.Unlock()
	return leaf, nil
}

func pemDER(b []byte) []byte {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil
	}
	return block.Bytes
}

// TLSConfig is installed on intercepted TLS connections. Only HTTP/1.1 is
// advertised here; HTTP/2 is negotiated and served by the h2 path when that
// capability is enabled.
func (c *CertAuthority) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Advertise h2 so clients that use it can still be intercepted; the
		// negotiated protocol is dispatched to the HTTP/2 server in http2.go.
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := hello.ServerName
			if host == "" {
				host = hello.Conn.LocalAddr().String()
			}
			return c.CertificateFor(host)
		},
	}
}

// InstallGuide explains how to trust the CA manually. The proxy never runs
// these commands: modifying a system trust store is a privileged, persistent
// change that must stay under the operator's control.
func (c *CertAuthority) InstallGuide() string {
	path := c.CAPath()
	var b strings.Builder
	fmt.Fprintf(&b, "本地 CA 证书：%s\nSHA-256：%s\n", path, c.Fingerprint())
	switch runtime.GOOS {
	case "darwin":
		fmt.Fprintf(&b, "安装：sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %q\n", path)
		b.WriteString("卸载：sudo security delete-certificate -Z " + strings.ReplaceAll(c.Fingerprint(), ":", "") + " /Library/Keychains/System.keychain\n")
	case "linux":
		fmt.Fprintf(&b, "安装：sudo cp %q /usr/local/share/ca-certificates/proxyware-ca.crt && sudo update-ca-certificates\n", path)
		b.WriteString("Firefox 需在 about:preferences#privacy 中单独导入。\n")
	case "windows":
		fmt.Fprintf(&b, "安装：certutil -addstore -f ROOT %q\n", path)
	default:
		b.WriteString("请把该证书导入浏览器或系统的受信任根证书列表。\n")
	}
	b.WriteString("请仅在确认指纹与上面一致后再信任；不再抓包时记得移除。")
	return b.String()
}

func hostOnly(authority string) string {
	if h, _, err := net.SplitHostPort(authority); err == nil {
		return h
	}
	return strings.Trim(authority, "[]")
}
