package temporalclient

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	failurepb "go.temporal.io/api/failure/v1"
	historypb "go.temporal.io/api/history/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/mocks"
)

func TestSourceRunActive(t *testing.T) {
	id := uuid.NewString()
	r := SourceRun{Namespace: "ns", Workflow: "wf", First: id, Current: id, WorkflowType: "wf-type", TaskQueue: "queue"}
	for _, tc := range []string{"running", "namespace", "workflow", "first", "closed", "current", "kind", "queue", "missing", "canceled"} {
		t.Run(tc, func(t *testing.T) {
			sdk := new(mocks.Client)
			c := &Client{temporal: sdk, namespace: "ns"}
			info := &workflowpb.WorkflowExecutionInfo{Execution: &commonpb.WorkflowExecution{WorkflowId: r.Workflow, RunId: id}, FirstRunId: id,
				Status: enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING, Type: &commonpb.WorkflowType{Name: r.WorkflowType}, TaskQueue: r.TaskQueue}
			ctx := t.Context()
			switch tc {
			case "namespace":
				c.namespace = "elsewhere"
			case "workflow":
				info.Execution.WorkflowId = "other"
			case "first":
				info.FirstRunId = uuid.NewString()
			case "closed":
				info.Status = enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED
			case "current":
				info.Execution.RunId = uuid.NewString()
			case "kind":
				info.Type.Name = "other"
			case "queue":
				info.TaskQueue = "public"
			case "missing":
				info = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tc != "namespace" {
				sdk.On("DescribeWorkflowExecution", mock.Anything, r.Workflow, "").Return(&workflowservice.DescribeWorkflowExecutionResponse{WorkflowExecutionInfo: info}, nil).Once()
			}
			if c.ConfirmSourceRun(ctx, r) != (tc == "running") {
				t.Fatal("unexpected decision")
			}
		})
	}
}

func TestSourceRunDirectEdge(t *testing.T) {
	r := SourceRun{WorkflowType: "kind", TaskQueue: "queue", Current: uuid.NewString()}
	for _, tc := range []string{"explicit", "omitted", "skipped", "cron", "retry", "unknown", "task", "future", "failure", "type", "queue", "event", "page", "archive", "raw", "extra", "missing"} {
		t.Run(tc, func(t *testing.T) {
			link := &historypb.WorkflowExecutionContinuedAsNewEventAttributes{WorkflowTaskCompletedEventId: 4, NewExecutionRunId: r.Current,
				Initiator: enumspb.CONTINUE_AS_NEW_INITIATOR_WORKFLOW, WorkflowType: &commonpb.WorkflowType{Name: r.WorkflowType}, TaskQueue: &taskqueuepb.TaskQueue{Name: r.TaskQueue}}
			event := &historypb.HistoryEvent{EventId: 5, EventType: enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CONTINUED_AS_NEW,
				Attributes: &historypb.HistoryEvent_WorkflowExecutionContinuedAsNewEventAttributes{WorkflowExecutionContinuedAsNewEventAttributes: link}}
			reply := &workflowservice.GetWorkflowExecutionHistoryResponse{History: &historypb.History{Events: []*historypb.HistoryEvent{event}}}
			switch tc {
			case "omitted":
				link.Initiator = enumspb.CONTINUE_AS_NEW_INITIATOR_UNSPECIFIED
			case "skipped":
				link.NewExecutionRunId = uuid.NewString()
			case "cron":
				link.Initiator = enumspb.CONTINUE_AS_NEW_INITIATOR_CRON_SCHEDULE
			case "retry":
				link.Initiator = enumspb.CONTINUE_AS_NEW_INITIATOR_RETRY
			case "unknown":
				link.Initiator = 99
			case "task":
				link.WorkflowTaskCompletedEventId = 0
			case "future":
				link.WorkflowTaskCompletedEventId = 6
			case "failure":
				link.Failure = &failurepb.Failure{} //nolint:staticcheck // SA1019: exercise legacy retry encoding.
			case "type":
				link.WorkflowType = nil
			case "queue":
				link.TaskQueue.Name = "other"
			case "event":
				event.EventType = enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_FAILED
			case "page":
				reply.NextPageToken = []byte{1}
			case "archive":
				reply.Archived = true
			case "raw":
				reply.RawHistory = []*commonpb.DataBlob{{}}
			case "extra":
				reply.History.Events = append(reply.History.Events, event)
			case "missing":
				reply = nil
			}
			if sourceLink(reply, r) != (tc == "explicit" || tc == "omitted") {
				t.Fatal("unexpected decision")
			}
		})
	}
}
