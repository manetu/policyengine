//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

// This file builds the anchor clients (S3, immudb) from their flags.

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	"github.com/urfave/cli/v3"
)

func buildS3Client(ctx context.Context, cmd *cli.Command, trustedNowMs int64, httpTimeout time.Duration) (scan.AnchorClient, error) {
	bucket := cmd.String("s3-bucket")
	if bucket == "" {
		return nil, fmt.Errorf("--s3-bucket is required when --anchor-type=s3")
	}
	accessKey := cmd.String("s3-access-key-id")
	secretKey, err := resolveSecret(cmd, "s3-secret-access-key")
	if err != nil {
		return nil, err
	}
	sessionToken, err := resolveSecret(cmd, "s3-session-token")
	if err != nil {
		return nil, err
	}
	if accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("--s3-access-key-id and --s3-secret-access-key are required when --anchor-type=s3")
	}
	tlsGroups, err := scan.ParseTLSGroups(cmd.String("tls-groups"))
	if err != nil {
		return nil, err
	}
	client, err := scan.NewS3Client(scan.S3Config{
		Bucket:          bucket,
		Region:          cmd.String("s3-region"),
		Endpoint:        cmd.String("s3-endpoint"),
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		SessionToken:    sessionToken,
		PathStyleAccess: cmd.Bool("s3-path-style"),
		TLSGroups:       tlsGroups,
		CACertPath:      cmd.String("s3-ca-cert"),
		AllowInsecure:   cmd.Bool("s3-allow-insecure"),
		Timeout:         httpTimeout,
		// Object-lock retain-until dates are judged against the same trusted
		// clock as the retention floor, not the local wall clock.
		Now: func() time.Time { return time.UnixMilli(trustedNowMs) },
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create s3 anchor client: %w", err)
	}
	return client, nil
}

func buildImmudbClient(cmd *cli.Command, httpTimeout time.Duration) (scan.AnchorClient, interface{}, error) {
	host := cmd.String("immudb-host")
	if host == "" {
		return nil, nil, fmt.Errorf("--immudb-host is required when --anchor-type=immudb")
	}
	if !cmd.IsSet("immudb-port") {
		return nil, nil, fmt.Errorf("--immudb-port is required when --anchor-type=immudb")
	}
	port, err := parseIntFlag(cmd, "immudb-port", 1, 65535)
	if err != nil {
		return nil, nil, err
	}
	database := cmd.String("immudb-database")
	if database == "" {
		return nil, nil, fmt.Errorf("--immudb-database is required when --anchor-type=immudb")
	}
	username := cmd.String("immudb-username")
	password, err := resolveSecret(cmd, "immudb-password")
	if err != nil {
		return nil, nil, err
	}
	if username == "" || password == "" {
		return nil, nil, fmt.Errorf("--immudb-username and --immudb-password are required when --anchor-type=immudb")
	}
	keyPath := cmd.String("immudb-public-key")
	if keyPath == "" {
		return nil, nil, fmt.Errorf("--immudb-public-key is required when --anchor-type=immudb")
	}
	pubKey, err := verifyio.LoadImmudbKey(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load immudb public key: %w", err)
	}
	maxAnchorDelay, err := verifyio.AnchorDelay(cmd)
	if err != nil {
		return nil, nil, err
	}
	tlsGroups, err := scan.ParseTLSGroups(cmd.String("tls-groups"))
	if err != nil {
		return nil, nil, err
	}
	client, err := scan.NewImmudbClient(scan.ImmudbConfig{
		MaxAnchorDelay: maxAnchorDelay,
		Host:           host,
		Port:           port,
		Database:       database,
		Username:       username,
		Password:       password,
		TLSGroups:      tlsGroups,
		CACertPath:     cmd.String("immudb-ca-cert"),
		AllowInsecure:  cmd.Bool("immudb-allow-insecure"),
		Timeout:        httpTimeout,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create immudb anchor client: %w", err)
	}
	return client, pubKey, nil
}

// anchorKeyID returns a SHA-256 fingerprint of the pinned anchor (immudb state)
// public key, or "" when there is none, so that a resume cannot swap the key
// that earlier roots were judged under.
func anchorKeyID(key interface{}) string {
	if key == nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "unmarshalable"
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
