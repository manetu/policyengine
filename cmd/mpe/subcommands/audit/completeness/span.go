//
//  Copyright © Manetu Inc. All rights reserved.
//

package completeness

import (
	"time"
)

// formatMillis renders epoch milliseconds as RFC 3339 UTC for display.
func formatMillis(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}
