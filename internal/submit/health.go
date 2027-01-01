package submit

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/uvamai/meiscope-collector/internal/retry"
)

// maxHealthAnswerBytes bounds the answer to a report: 204 has no body.
const maxHealthAnswerBytes = 4 << 10

// maxHealthBodyBytes is the core's limit on a report (16 KiB).
const maxHealthBodyBytes = 16 << 10

// ErrHealthTooLarge is a report above the core's limit; it is not sent.
var ErrHealthTooLarge = errors.New("health: the report is larger than 16 KiB")

// PostHealth sends one health report (POST /collector/v1/health), a body that
// health.Encode made, as plain JSON. It sends once, without retries: a lost
// report does no harm, because the next one holds the same totals. Any answer
// but 204 is an error: 429 (a report less than a minute after the last, 0.13.0)
// waits for the next interval, and a core older than 0.13.0 answers 503.
func (c *Client) PostHealth(ctx context.Context, body []byte) error {
	if len(body) == 0 || len(body) > maxHealthBodyBytes {
		return ErrHealthTooLarge
	}
	err := c.send(ctx, retry.Policy{}, http.MethodPost, HealthPath, body, false, http.StatusNoContent, maxHealthAnswerBytes, nil, func([]byte) error { return nil })
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	return nil
}
