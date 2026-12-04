//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/manetu/policyengine/internal/audit/scan"
	"github.com/manetu/policyengine/internal/cli/timeparse"
	"github.com/manetu/policyengine/internal/cli/verifyio"
	auditverify "github.com/manetu/policyengine/pkg/audit/verify"
	"github.com/urfave/cli/v3"
)

// builtConfig is buildConfig's output: the fully-resolved scan.Config plus
// the pieces Run needs again after Scan returns (the anchor client, to
// re-enumerate a finding's window when assembling a counter-example bundle;
// the output path to write it to).
type builtConfig struct {
	scanCfg    scan.Config
	anchor     scan.AnchorClient
	outputPath string
	// outputExplicit is true when -o/--output was given: only then is the file
	// reserved up front. The default path is created lazily, if at all.
	outputExplicit bool
	// findingsOut is the --findings-out path ("" when unset); format is
	// "text" or "json".
	findingsOut string
	format      string
	// progress is the resolved --progress mode (auto is resolved against the
	// terminal at run time); progressInterval is the plain-mode period.
	progress         string
	progressInterval time.Duration
	// checkpoint is the --checkpoint file (nil when unset); resume is --resume.
	checkpoint *scan.Checkpoint
	resume     bool
	warnings   []string // non-fatal config notices Run prints to stderr
}

// buildConfig validates and resolves every flag into buildConfig's fields,
// or returns an error describing exactly which flag is missing/invalid --
// Run maps any such error to exit 3, mirroring mpe audit bundle verify's
// config/key-load error convention.
func buildConfig(ctx context.Context, cmd *cli.Command) (*builtConfig, error) {
	// Without --partitions the scan covers every partition, resolved from the
	// partition_count the notary signed into its roots.
	var partitions []int
	allPartitions := !cmd.IsSet("partitions")
	if !allPartitions {
		var err error
		if partitions, err = parsePartitions(cmd.String("partitions")); err != nil {
			return nil, err
		}
	}

	now := nowFunc()

	if err := rejectSharedOutputPaths(cmd); err != nil {
		return nil, err
	}
	checkpoint, err := openCheckpoint(cmd)
	if err != nil {
		return nil, err
	}
	var fromTS, toTS int64
	if cmd.Bool("resume") && !windowFlagsSet(cmd) {
		// A resumed scan covers the checkpoint's window: --last and an
		// implicit "now" would otherwise move it between runs.
		var ok bool
		if fromTS, toTS, ok = checkpoint.Window(); !ok {
			return nil, fmt.Errorf("--resume: the checkpoint records no window")
		}
	} else if fromTS, toTS, err = resolveWindow(cmd, now); err != nil {
		return nil, err
	}

	notaryKeyPaths := cmd.StringSlice("notary-public-key")
	if len(notaryKeyPaths) == 0 {
		return nil, fmt.Errorf("--notary-public-key is required")
	}
	pinned, err := verifyio.LoadNotaryKeys(notaryKeyPaths)
	if err != nil {
		return nil, fmt.Errorf("failed to load notary public key: %w", err)
	}
	// Always verify through a keyring: each pinned key's id is derived from
	// the key itself, and the signed envelope's key_id acts as a selector, so a
	// root whose key id matches no pinned key cannot pass as verified against
	// whatever key happened to be supplied (the same rule as `audit bundle verify`).
	notaryPubKey, err := auditverify.NewKeyring(pinned...)
	if err != nil {
		return nil, fmt.Errorf("failed to load notary public key: %w", err)
	}

	notaryURL := cmd.String("notary-url")
	if notaryURL == "" {
		return nil, fmt.Errorf("--notary-url is required")
	}

	var warnings []string
	if cmd.Bool("notary-allow-insecure") && strings.HasPrefix(strings.ToLower(notaryURL), "http://") {
		warnings = append(warnings, "--notary-url is plain HTTP (--notary-allow-insecure); notary traffic and any --notary-auth-header are sent in cleartext")
	}
	authHeader, err := resolveSecret(cmd, "notary-auth-header")
	if err != nil {
		return nil, err
	}
	httpTimeout, err := parseTimeoutFlag(cmd, "http-timeout")
	if err != nil {
		return nil, err
	}
	tlsGroups, err := scan.ParseTLSGroups(cmd.String("tls-groups"))
	if err != nil {
		return nil, err
	}
	notary, err := scan.NewNotaryClient(scan.NotaryConfig{
		BaseURL:       notaryURL,
		AuthHeader:    authHeader,
		TLSGroups:     tlsGroups,
		CACertPath:    cmd.String("notary-ca-cert"),
		AllowInsecure: cmd.Bool("notary-allow-insecure"),
		Timeout:       httpTimeout,
	})
	if err != nil {
		return nil, err
	}

	trustedNowMs := now.UnixMilli()
	if cmd.IsSet("trusted-now") {
		trustedNowMs, err = timeparse.Parse("trusted-now", cmd.String("trusted-now"), now)
		if err != nil {
			return nil, err
		}
		if w, err := checkFutureTrustedNow(trustedNowMs, now, cmd.Bool("allow-future-trusted-now")); err != nil {
			return nil, err
		} else if w != "" {
			warnings = append(warnings, w)
		}
	}

	concurrency, err := parseIntFlag(cmd, "concurrency", 1, 1<<20)
	if err != nil {
		return nil, err
	}
	rootConcurrency, err := parseIntFlag(cmd, "root-concurrency", 1, 1024)
	if err != nil {
		return nil, err
	}
	maxMemory, err := parseByteSizeFlag(cmd, "max-memory")
	if err != nil {
		return nil, err
	}
	maxRoots, err := parseIntFlag(cmd, "max-roots", 0, 1<<30)
	if err != nil {
		return nil, err
	}
	batchSize, err := parseIntFlag(cmd, "record-existence-batch-size", 1, scan.MaxRecordExistenceBatchSize)
	if err != nil {
		return nil, err
	}

	maxFindings, err := parseIntFlag(cmd, "max-findings-in-memory", 0, 1<<30)
	if err != nil {
		return nil, err
	}
	if cmd.IsSet("max-findings-in-memory") && maxFindings == 0 {
		maxFindings = -1 // scan.Config: negative retains none
	}
	format := strings.ToLower(strings.TrimSpace(cmd.String("format")))
	switch format {
	case "":
		format = "text"
	case "text", "json":
	default:
		return nil, fmt.Errorf("invalid --format %q (must be text or json)", cmd.String("format"))
	}

	progressMode, err := parseProgressMode(cmd.String("progress"))
	if err != nil {
		return nil, err
	}
	progressInterval, err := parseTimeoutFlag(cmd, "progress-interval")
	if err != nil {
		return nil, err
	}

	if err := rejectForeignAnchorFlags(cmd, cmd.String("anchor-type")); err != nil {
		return nil, err
	}

	warnings = append(warnings, insecureAnchorWarnings(cmd, cmd.String("anchor-type"))...)

	var anchor scan.AnchorClient
	var anchorPubKey interface{}
	switch anchorType := cmd.String("anchor-type"); anchorType {
	case "s3":
		anchor, err = buildS3Client(ctx, cmd, trustedNowMs, httpTimeout)
	case "immudb":
		anchor, anchorPubKey, err = buildImmudbClient(cmd, httpTimeout)
	case "":
		return nil, fmt.Errorf("--anchor-type is required (s3 or immudb)")
	default:
		return nil, fmt.Errorf("invalid --anchor-type %q (must be s3 or immudb)", anchorType)
	}
	if err != nil {
		return nil, err
	}

	maxHeadAge, err := headAgeConfig(cmd)
	if err != nil {
		return nil, err
	}

	outputPath := cmd.String("output")
	outputExplicit := outputPath != ""
	if outputPath == "" {
		outputPath = fmt.Sprintf("completeness-counterexample-%s.mpeb", time.Now().UTC().Format("20060102T150405Z"))
	}

	targetID := scanTargetID(cmd, notaryURL, notaryPubKey.IDs(), anchorKeyID(anchorPubKey))

	return &builtConfig{
		scanCfg: scan.Config{
			TargetID:                 targetID,
			Partitions:               partitions,
			AllPartitions:            allPartitions,
			FromTS:                   fromTS,
			ToTS:                     toTS,
			Anchor:                   anchor,
			Notary:                   notary,
			NotaryPubKey:             notaryPubKey,
			AnchorPubKey:             anchorPubKey,
			TrustedNowMs:             trustedNowMs,
			MaxHeadAge:               maxHeadAge,
			Concurrency:              concurrency,
			RootConcurrency:          rootConcurrency,
			MaxMemoryBytes:           maxMemory,
			MaxRoots:                 maxRoots,
			RecordExistenceBatchSize: batchSize,
			SkipContent:              cmd.Bool("skip-content"),
			MaxFindingsInMemory:      maxFindings,
			FailFast:                 cmd.Bool("fail-fast"),
			Checkpoint:               checkpoint,
		},
		anchor:         anchor,
		outputPath:     outputPath,
		outputExplicit: outputExplicit,
		findingsOut:    cmd.String("findings-out"),
		format:         format,
		warnings:       warnings,

		progress:         progressMode,
		progressInterval: progressInterval,
		checkpoint:       checkpoint,
		resume:           cmd.Bool("resume"),
	}, nil
}

// windowFlagsSet reports whether any of --from-ts, --last, --to-ts was given.
func windowFlagsSet(cmd *cli.Command) bool {
	return cmd.IsSet("from-ts") || cmd.IsSet("last") || cmd.IsSet("to-ts")
}

// openCheckpoint validates --checkpoint, --resume and --checkpoint-interval
// and opens the checkpoint; it returns nil when neither flag is given.
func openCheckpoint(cmd *cli.Command) (*scan.Checkpoint, error) {
	path := cmd.String("checkpoint")
	resume := cmd.Bool("resume")
	if path == "" {
		if resume {
			return nil, fmt.Errorf("--resume requires --checkpoint FILE")
		}
		if cmd.IsSet("checkpoint-interval") {
			return nil, fmt.Errorf("--checkpoint-interval requires --checkpoint FILE")
		}
		return nil, nil
	}
	interval, err := parseTimeoutFlag(cmd, "checkpoint-interval")
	if err != nil {
		return nil, err
	}
	return scan.NewCheckpoint(scan.CheckpointOptions{Path: path, Resume: resume, Interval: interval, FindingsOut: cmd.String("findings-out")})
}

// scanTargetID fingerprints what this run scans -- the anchor endpoint, bucket
// or database, the notary URL, the pinned notary key ids and the pinned immudb
// state key (empty for S3) -- so a checkpoint can
// refuse to be resumed against a different target. Credentials are not part of
// it, and only a hash is stored.
func scanTargetID(cmd *cli.Command, notaryURL string, keyIDs []string, anchorKey string) string {
	ids := append([]string(nil), keyIDs...)
	sort.Strings(ids)
	parts := []string{
		"anchor=" + cmd.String("anchor-type"),
		"s3-bucket=" + cmd.String("s3-bucket"),
		"s3-endpoint=" + cmd.String("s3-endpoint"),
		"s3-region=" + cmd.String("s3-region"),
		"immudb-host=" + cmd.String("immudb-host"),
		"immudb-port=" + cmd.String("immudb-port"),
		"immudb-database=" + cmd.String("immudb-database"),
		"notary=" + notaryURL,
		"keys=" + strings.Join(ids, ","),
		"anchor-key=" + anchorKey,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}
