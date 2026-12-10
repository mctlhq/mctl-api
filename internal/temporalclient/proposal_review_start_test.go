package temporalclient

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"go.temporal.io/sdk/client"
)

// Only starts Temporal execution records. No workflow worker is needed.
func TestProposalReviewAbsorbedStartKeepsOriginalMemo(t *testing.T) {
	address := os.Getenv("TEST_TEMPORAL_ADDRESS")
	if address == "" {
		t.Skip("TEST_TEMPORAL_ADDRESS not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	raw, err := client.Dial(client.Options{HostPort: address})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := &Client{temporal: raw}
	issue := fmt.Sprintf("https://github.com/mctlhq/fixture/issues/%d", time.Now().UnixNano()%1000000000+1)
	workflow, run, err := c.StartDevLoopWorkflow(WithDevLoopStartMarker(ctx, "first-start"), issue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.TerminateWorkflow(ctx, workflow, run, "test cleanup") }()
	secondWorkflow, secondRun, err := c.StartDevLoopWorkflow(WithDevLoopStartMarker(ctx, "absorbed-start"), issue)
	if err != nil || secondWorkflow != workflow || secondRun != run {
		t.Fatalf("expected USE_EXISTING on second start: %v", err)
	}
	read, err := c.DescribeDevLoopRun(ctx, workflow, run)
	if err != nil || read == nil || read.RunID != run || read.StartMarker != "first-start" || !read.StartTime.After(time.Unix(0, 0)) {
		t.Fatalf("describe did not prove original caller and run: %v", err)
	}
}
