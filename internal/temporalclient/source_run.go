package temporalclient

import (
	"context"
	"time"

	"github.com/google/uuid"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/workflowservice/v1"
)

// SourceRun pins an independently authorized run. Previous is populated
// only for a direct, explicitly authorized Continue-As-New transition.
type SourceRun struct {
	Namespace, Workflow, First, Current, Previous, WorkflowType, TaskQueue string
}

func sourceUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}

// ConfirmSourceRun never selects the latest execution by caller-supplied
// run ID. A shared first run ID alone would also admit retries and resets.
func (c *Client) ConfirmSourceRun(ctx context.Context, r SourceRun) bool {
	if c == nil || c.temporal == nil || c.namespace == "" || r.Namespace != c.namespace || r.Workflow == "" ||
		r.WorkflowType == "" || r.TaskQueue == "" || !sourceUUID(r.First) || !sourceUUID(r.Current) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if r.Previous != "" {
		if !sourceUUID(r.Previous) || r.Previous == r.Current || r.Current == r.First || !c.sourceContinuation(ctx, r) {
			return false
		}
	}
	reply, err := c.temporal.DescribeWorkflowExecution(ctx, r.Workflow, "")
	info := reply.GetWorkflowExecutionInfo()
	return err == nil && ctx.Err() == nil && info.GetStatus() == enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING &&
		info.GetExecution().GetWorkflowId() == r.Workflow && info.GetExecution().GetRunId() == r.Current &&
		info.GetFirstRunId() == r.First && info.GetType().GetName() == r.WorkflowType && info.GetTaskQueue() == r.TaskQueue
}

func (c *Client) sourceContinuation(ctx context.Context, r SourceRun) bool {
	reply, err := c.temporal.WorkflowService().GetWorkflowExecutionHistory(ctx, &workflowservice.GetWorkflowExecutionHistoryRequest{
		Namespace: r.Namespace, Execution: &commonpb.WorkflowExecution{WorkflowId: r.Workflow, RunId: r.Previous},
		HistoryEventFilterType: enumspb.HISTORY_EVENT_FILTER_TYPE_CLOSE_EVENT, SkipArchival: true, MaximumPageSize: 1,
	})
	return err == nil && sourceLink(reply, r)
}

func sourceLink(reply *workflowservice.GetWorkflowExecutionHistoryResponse, r SourceRun) bool {
	events := reply.GetHistory().GetEvents()
	if reply.GetArchived() || len(reply.GetRawHistory()) != 0 || len(reply.GetNextPageToken()) != 0 || len(events) != 1 {
		return false
	}
	event := events[0]
	link := event.GetWorkflowExecutionContinuedAsNewEventAttributes()
	if link.GetFailure() != nil { //nolint:staticcheck // SA1019: reject retries encoded by older Temporal servers.
		return false
	}
	// Temporal 1.32.3 can omit initiator for SDK commands. Require a
	// preceding workflow-task completion for both accepted encodings.
	return event.GetEventType() == enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_CONTINUED_AS_NEW &&
		(link.GetInitiator() == enumspb.CONTINUE_AS_NEW_INITIATOR_WORKFLOW || link.GetInitiator() == enumspb.CONTINUE_AS_NEW_INITIATOR_UNSPECIFIED) &&
		link.GetWorkflowTaskCompletedEventId() > 0 && link.GetWorkflowTaskCompletedEventId() < event.GetEventId() &&
		link.GetNewExecutionRunId() == r.Current &&
		link.GetWorkflowType().GetName() == r.WorkflowType && link.GetTaskQueue().GetName() == r.TaskQueue
}

// ConfirmSourceRun fails closed during startup and reconnects.
func (r *Reconnecting) ConfirmSourceRun(ctx context.Context, run SourceRun) bool {
	return r != nil && r.current.Load().ConfirmSourceRun(ctx, run)
}
