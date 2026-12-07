package release

// OperationWake carries the operation identity without execution authority.
type OperationWake struct {
	Project     string `json:"project"`
	OperationID string `json:"operation_id"`
}
