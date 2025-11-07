package selfcert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// CertificatePair represents the final TLS certificate data as constituent
// parts.
type CertificatePair struct {
	Certificate    tls.Certificate
	PrivateKeyPEM  []byte
	PublicKeyPEM   []byte
	CertificatePEM []byte
}

// String renders the TLS cert as a set of PEM blocks suitable for writing
// to stdout or to a file.
func (cp CertificatePair) String() string {
	return fmt.Sprintf(
		"%s%s%s",
		string(cp.PrivateKeyPEM),
		string(cp.PublicKeyPEM),
		string(cp.CertificatePEM),
	)
}

// CertConfig provides the necessary input information required to generate
// a valid TLS certificate.
type CertConfig struct {
	// Bits represents the cipher strength for the generated certificate.
	// Examples: 2048 or 4096.
	Bits int
	// Subject represents all of the issuer contact details, e.g. locality,
	// state/province, and common name.
	Subject pkix.Name
	// Expires represents the time and date that the certificate is valid until.
	Expires time.Time
	// Hostnames is a set of alternative names that the certificate will
	// work for.
	Hostnames []string
	// IPAddresses is a set of alternate IP addresses the certificate will
	// work for.
	IPAddresses []net.IP
}

// NewCertConfig creates a new [CertConfig] with all of the required details
// filled in to workable defaults. It will add _all_ found local IP addresses
// as alternative IP addresses. It will also add the [os.Hostname] and
// "localhost" as valid alternate names. The expires date will be set to
// 20 years from the current time.
func NewCertConfig() CertConfig {
	hostname, _ := os.Hostname()

	ips := make([]net.IP, 0)
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		ip, _, _ := net.ParseCIDR(addr.String())
		ips = append(ips, ip)
	}

	return CertConfig{
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"None"},
			OrganizationalUnit: []string{"None"},
			Locality:           []string{"Atlanta"},
			Province:           []string{"Georgia"},
			CommonName:         hostname,
		},
		Bits:        4096,
		Expires:     time.Now().AddDate(20, 0, 0),
		Hostnames:   []string{hostname, "localhost"},
		IPAddresses: ips,
	}
}

// NewCertificate generates a new self-signed TLS certificate.
func NewCertificate(config CertConfig) (*CertificatePair, error) {
	key, err := rsa.GenerateKey(rand.Reader, config.Bits)
	if err != nil {
		return nil, fmt.Errorf("unable to create private key: %w", err)
	}

	keyBytes := x509.MarshalPKCS1PrivateKey(key)
	keyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: keyBytes,
	})

	pubKeyBytes := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	pubKeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubKeyBytes,
	})

	notBefore := time.Now()
	notAfter := config.Expires

	template := x509.Certificate{
		IsCA:                  true,
		SerialNumber:          big.NewInt(0),
		Subject:               config.Subject,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign |
				x509.KeyUsageDigitalSignature |
				x509.KeyUsageKeyEncipherment |
				x509.KeyUsageDataEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
			x509.ExtKeyUsageCodeSigning,
			x509.ExtKeyUsageEmailProtection,
			x509.ExtKeyUsageTimeStamping,
		},
		DNSNames:    config.Hostnames,
		IPAddresses: config.IPAddresses,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("unable to generate certificate: %w", err)
	}

	certPem := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	})

	cert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		return nil, fmt.Errorf("unable to build X509 certificate: %w", err)
	}

	result := &CertificatePair{
		CertificatePEM: certPem,
		PrivateKeyPEM:  keyPem,
		PublicKeyPEM:   pubKeyPem,
		Certificate:    cert,
	}
	return result, nil
}
