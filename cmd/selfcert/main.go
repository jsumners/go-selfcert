package main

import (
	"crypto/x509/pkix"
	"fmt"
	"github.com/MakeNowJust/heredoc/v2"
	"github.com/jsumners/go-rfc3339"
	"github.com/jsumners/go-selfcert"
	"github.com/jsumners/go-selfcert/internal/misc"
	"github.com/spf13/pflag"
	"log"
	"net"
	"os"
	"path"
	"time"
)

var binaryName = path.Base(os.Args[0])
var currentDateTime = rfc3339.NewFromTime(time.Now().AddDate(5, 0, 0))
var usagePreamble = heredoc.Doc(`
Generate a self-signed certificate.

This tool generates a self-signed certificate that is usable for a wide
variety of purposes, e.g. securing a web server or signing a file. The details
of the certificate a easily set via the available flags.

The certificate parts will be written to stdout as PEM formatted blocks.

Flags:
`)
var examples = heredoc.Docf(`
Examples:

  # Generate a cert that expires at 00:00 on 2050-01-03:
  %[1]s -e 2050-01-30

  # Add a set of domains and IP addresses:
  %[1]s -D foo.example.com,bar.example.com -i 127.0.0.1,10.0.0.5
`, binaryName)

func main() {
	err := run(os.Args)
	if err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	flags := pflag.NewFlagSet(args[0], pflag.ExitOnError)
	// flags.BoolP("debug", "d", false, "Verbose output (on stderr)")
	flags.BoolP("version", "v", false, "Print out the version and quit")
	flags.IntP("bits", "b", 4096, "Cipher strength in bits")
	flags.StringP("commonname", "n", "localhost", "Common name in cert subject")
	flags.StringP("country", "c", "US", "Country name (abbreviation) in cert subject")
	flags.StringP("state", "s", "Georgia", "State or province name in cert subject")
	flags.StringP("locality", "l", "Atlanta", "Locality name in cert subject")
	flags.StringP("organization", "o", "None", "Organization name in cert subject")
	flags.StringP("ou", "u", "None", "Organizational unit in cert subject")
	flags.StringP("expires", "e", currentDateTime.ToString(), "Expires date as an RFC 3339 full-date or date-time string")
	flags.StringSliceP("domains", "D", []string{"localhost"}, "Set of domains to add to the cert")
	flags.StringSliceP("ips", "i", []string{"127.0.0.1"}, "Set of IP addresses to add to the cert")
	flags.SortFlags = false
	flags.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s\n", usagePreamble)
		flags.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n%s\n", examples)
	}
	flags.Parse(args)

	version, _ := flags.GetBool("version")
	if version == true {
		misc.Version()
		return nil
	}

	bits, _ := flags.GetInt("bits")
	cname, _ := flags.GetString("commonname")
	country, _ := flags.GetString("country")
	state, _ := flags.GetString("state")
	locality, _ := flags.GetString("locality")
	org, _ := flags.GetString("organization")
	ou, _ := flags.GetString("ou")
	expires, _ := flags.GetString("expires")
	domains, _ := flags.GetStringSlice("domains")
	ips, _ := flags.GetStringSlice("ips")

	parsedExpires, err := parseExpires(expires)
	if err != nil {
		return err
	}
	parsedIps, err := parseIps(ips)
	if err != nil {
		return err
	}

	subject := pkix.Name{
		Country:            []string{country},
		Organization:       []string{org},
		OrganizationalUnit: []string{ou},
		Locality:           []string{locality},
		Province:           []string{state},
		CommonName:         cname,
	}
	config := selfcert.CertConfig{
		Bits:        bits,
		Subject:     subject,
		Expires:     parsedExpires.Time,
		Hostnames:   domains,
		IPAddresses: parsedIps,
	}
	certDetails, err := selfcert.NewCertificate(config)
	if err != nil {
		return err
	}

	fmt.Printf("%s", certDetails)

	return nil
}

func parseExpires(expires string) (rfc3339.DateTime, error) {
	var parsedExpires rfc3339.DateTime
	var parseExpiresErr error
	if len(expires) == 10 {
		// Must be a full-date string.
		var p rfc3339.FullDate
		p, parseExpiresErr = rfc3339.NewFullDateFromString(expires)
		parsedExpires = p.ToDateTime()
	} else {
		// Assume it is a date-time string.
		var p rfc3339.DateTime
		p, parseExpiresErr = rfc3339.NewDateTimeFromString(expires)
		parsedExpires = p
	}
	if parseExpiresErr != nil {
		return rfc3339.DateTime{}, fmt.Errorf("could not parse expires string: %w", parseExpiresErr)
	}
	return parsedExpires, nil
}

func parseIps(ips []string) ([]net.IP, error) {
	result := make([]net.IP, 0)

	var err error
	for _, ipString := range ips {
		ip := net.ParseIP(ipString)
		if ip == nil {
			err = fmt.Errorf("failed to parse ip address: %s", ipString)
			break
		}
		result = append(result, ip)
	}

	return result, err
}
