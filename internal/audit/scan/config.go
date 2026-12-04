//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// S3Config is the connection settings for an S3 anchor: an explicit endpoint
// override for S3-compatible stores (MinIO, Ceph RGW, ...), path-style
// addressing for those endpoints, static credentials, and an optional pinned
// CA cert.
type S3Config struct {
	Bucket          string
	Region          string // required when Endpoint is empty (the SDK derives the regional endpoint from it)
	Endpoint        string // e.g. "https://minio.internal:9000"; empty selects the standard AWS endpoint
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // optional; for STS, SSO or assume-role credentials
	PathStyleAccess bool
	CACertPath      string        // PEM CA bundle to pin TLS trust; empty uses the system trust store
	AllowInsecure   bool          // permit a plain http:// Endpoint (development only)
	Timeout         time.Duration // per-request timeout incl. body read; zero selects DefaultHTTPTimeout
	TLSGroups       []tls.CurveID // TLS key-exchange groups to offer, in preference order; nil keeps the Go default (see ParseTLSGroups)
	// Now is the clock object-lock retain-until dates are compared with; pass
	// the verifier's trusted clock. Nil selects the wall clock.
	Now func() time.Time
}

// NewS3Client builds an S3Client backed by a real aws-sdk-go-v2 client.
func NewS3Client(cfg S3Config) (*S3Client, error) {
	if cfg.Endpoint == "" && cfg.Region == "" {
		return nil, fmt.Errorf("scan: s3 config requires an explicit Region when Endpoint is empty")
	}
	// The listing and the Object Lock / checksum headers are the evidence that
	// roots exist, so a plaintext endpoint is refused unless explicitly allowed
	// -- the same refuse-unless-flag rule as the notary and immudb clients.
	if cfg.Endpoint != "" {
		// The parse error is not wrapped: it would echo the endpoint, which may
		// carry credentials in its userinfo.
		u, err := url.Parse(cfg.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("scan: s3 config: --s3-endpoint is not a valid URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
		case "http":
			if !cfg.AllowInsecure {
				return nil, fmt.Errorf("scan: refusing to create an s3 client over plain HTTP: use an https:// --s3-endpoint, or pass --s3-allow-insecure for development")
			}
		default:
			return nil, fmt.Errorf("scan: s3 config: --s3-endpoint must be an https:// URL (or http:// with --s3-allow-insecure)")
		}
	}
	httpClient := newHTTPClient(cfg.Timeout)
	if cfg.CACertPath != "" {
		pool, err := loadCAPool("s3", cfg.CACertPath)
		if err != nil {
			return nil, err
		}
		httpClient.Transport = transportWithCA(pool, cfg.TLSGroups)
	} else if len(cfg.TLSGroups) > 0 {
		httpClient.Transport = transportWithCA(nil, cfg.TLSGroups)
	}

	region := cfg.Region
	if region == "" {
		region = "us-east-1" // endpoint override present; region only labels SigV4 signing
	}

	client := s3.New(s3.Options{
		Region:       region,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken),
		HTTPClient:   httpClient,
		UsePathStyle: cfg.PathStyleAccess,
		BaseEndpoint: nonEmptyPtr(cfg.Endpoint),
	})
	return &S3Client{Client: client, Bucket: cfg.Bucket, Now: cfg.Now}, nil
}

func nonEmptyPtr(s string) *string {
	if s == "" {
		return nil
	}
	return aws.String(s)
}

// ImmudbConfig is the connection settings for an immudb anchor.
type ImmudbConfig struct {
	Host          string
	Port          int
	Database      string
	Username      string
	Password      string
	CACertPath    string // PEM CA bundle to pin TLS trust; empty + AllowInsecure selects plain HTTP
	AllowInsecure bool
	Timeout       time.Duration // per-request timeout incl. body read; zero selects DefaultHTTPTimeout
	// MaxAnchorDelay bounds how long after a root was sealed it may have been
	// anchored; zero selects verify.DefaultMaxAnchorDelay and a negative value
	// (verify.NoAnchorDelayLimit) disables the check.
	MaxAnchorDelay time.Duration
	TLSGroups      []tls.CurveID // TLS key-exchange groups to offer; nil keeps the Go default (see ParseTLSGroups)
}

// NewImmudbClient builds an ImmudbClient. If CACertPath is set, the base URL
// is https:// with trust pinned to that CA; otherwise AllowInsecure must be
// true to select plain http:// (immudb's login sends credentials in the
// request body, so plaintext transport exposes them to any network
// observer -- refuse-unless-flag).
func NewImmudbClient(cfg ImmudbConfig) (*ImmudbClient, error) {
	httpClient := newHTTPClient(cfg.Timeout)
	scheme := "http"
	switch {
	case cfg.CACertPath != "":
		pool, err := loadCAPool("immudb", cfg.CACertPath)
		if err != nil {
			return nil, err
		}
		httpClient.Transport = transportWithCA(pool, cfg.TLSGroups)
		scheme = "https"
	case cfg.AllowInsecure:
		// plain http, as requested
	default:
		return nil, fmt.Errorf("scan: refusing to create an immudb client over plain HTTP: pin a CA with --immudb-ca-cert, or pass --immudb-allow-insecure for development")
	}
	baseURL := scheme + "://" + net.JoinHostPort(strings.Trim(cfg.Host, "[]"), strconv.Itoa(cfg.Port))
	// The login scopes to immudb's default database when none is named. Name it,
	// because the anchor records the database it was read from.
	database := cfg.Database
	if database == "" {
		database = "defaultdb"
	}
	return &ImmudbClient{
		BaseURL:    baseURL,
		Database:   database,
		Username:   cfg.Username,
		Password:   cfg.Password,
		HTTPClient: httpClient,

		MaxAnchorDelay: cfg.MaxAnchorDelay,
	}, nil
}

// loadCAPool reads the PEM CA bundle that pins TLS trust for one backend. kind
// ("s3", "immudb" or "notary") names the backend and its --<kind>-ca-cert flag
// in the errors.
func loadCAPool(kind, path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) // #nosec G304 -- the CLI reads the CA bundle path the operator supplied
	if err != nil {
		return nil, fmt.Errorf("scan: %s config: failed to read the CA bundle given by --%s-ca-cert: %w", kind, kind, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("scan: %s config: the file given by --%s-ca-cert does not contain a valid PEM certificate", kind, kind)
	}
	return pool, nil
}

// transportWithCA clones http.DefaultTransport (keeping proxy-from-env,
// timeouts and connection pooling), pins its trust roots to pool (nil keeps the
// system trust store) and, when groups is non-empty, restricts the TLS
// key-exchange groups it offers to exactly groups.
func transportWithCA(pool *x509.CertPool, groups []tls.CurveID) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	minVersion := uint16(tls.VersionTLS12)
	if tls13OnlyGroups(groups) {
		// The ML-KEM hybrid groups exist only in TLS 1.3, so a pin to them can
		// never be satisfied by TLS 1.2; say so by requiring 1.3 up front.
		minVersion = tls.VersionTLS13
	}
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: minVersion, CurvePreferences: groups}
	return t
}

// tls13OnlyGroups reports whether every group is an ML-KEM hybrid, which TLS 1.2
// cannot negotiate. An empty list is the Go default, which is not.
func tls13OnlyGroups(groups []tls.CurveID) bool {
	if len(groups) == 0 {
		return false
	}
	for _, g := range groups {
		switch g {
		case tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768:
		default:
			return false
		}
	}
	return true
}

// TLSGroupsCNSA is the CNSA 2.0 key-exchange profile: the hybrid
// SecP384r1MLKEM1024 only, with no fallback to a weaker group.
var TLSGroupsCNSA = []tls.CurveID{tls.SecP384r1MLKEM1024}

// tlsGroupNames maps lower-cased group names, which are matched case-insensitively.
var tlsGroupNames = map[string]tls.CurveID{
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024,
	"secp256r1mlkem768":  tls.SecP256r1MLKEM768,
	"x25519mlkem768":     tls.X25519MLKEM768,
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"secp384r1":          tls.CurveP384,
	"secp521r1":          tls.CurveP521,
}

// ParseTLSGroups resolves a --tls-groups value: "" or "default" keeps the Go
// default (nil), "cnsa" selects TLSGroupsCNSA, and anything else is a
// comma-separated list of group names, matched case-insensitively (e.g.
// "SecP384r1MLKEM1024,secp384r1"). Unknown names are an error, never silently
// dropped: a pinned profile that fails open is worse than none.
func ParseTLSGroups(s string) ([]tls.CurveID, error) {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "default":
		return nil, nil
	case "cnsa":
		return append([]tls.CurveID(nil), TLSGroupsCNSA...), nil
	}
	var out []tls.CurveID
	for _, name := range strings.Split(s, ",") {
		name = strings.TrimSpace(name)
		id, ok := tlsGroupNames[strings.ToLower(name)]
		if !ok {
			return nil, fmt.Errorf("scan: unknown TLS group %q in --tls-groups (want cnsa, default, or a list of SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768, x25519, secp256r1, secp384r1, secp521r1)", name)
		}
		out = append(out, id)
	}
	return out, nil
}

// NotaryConfig configures NewNotaryClient.
type NotaryConfig struct {
	BaseURL       string
	AuthHeader    string
	CACertPath    string        // PEM CA bundle to pin TLS trust; empty uses the system trust store
	AllowInsecure bool          // permit a plain http:// BaseURL (development only)
	Timeout       time.Duration // per-request timeout incl. body read; zero selects DefaultHTTPTimeout
	TLSGroups     []tls.CurveID // TLS key-exchange groups to offer; nil keeps the Go default (see ParseTLSGroups)
}

// NewNotaryClient builds a NotaryClient. A plain http:// BaseURL is refused
// unless AllowInsecure is set, since the Authorization header would travel in
// cleartext -- the same refuse-unless-flag rule as NewImmudbClient. A
// CACertPath pins TLS trust to that bundle.
func NewNotaryClient(cfg NotaryConfig) (*NotaryClient, error) {
	// The parse error is not wrapped: it would echo the URL, which may carry
	// credentials in its userinfo.
	u, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("scan: notary config: --notary-url is not a valid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !cfg.AllowInsecure {
			return nil, fmt.Errorf("scan: refusing to create a notary client over plain HTTP: use an https:// --notary-url, or pass --notary-allow-insecure for development")
		}
	default:
		return nil, fmt.Errorf("scan: notary config: --notary-url must be https (or http with --notary-allow-insecure), got %q", u.Scheme)
	}
	httpClient := newHTTPClient(cfg.Timeout)
	if cfg.CACertPath != "" {
		pool, err := loadCAPool("notary", cfg.CACertPath)
		if err != nil {
			return nil, err
		}
		httpClient.Transport = transportWithCA(pool, cfg.TLSGroups)
	} else if len(cfg.TLSGroups) > 0 {
		httpClient.Transport = transportWithCA(nil, cfg.TLSGroups)
	}
	return &NotaryClient{BaseURL: cfg.BaseURL, HTTPClient: httpClient, AuthHeader: cfg.AuthHeader}, nil
}
