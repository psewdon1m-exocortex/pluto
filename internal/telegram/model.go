package telegram

import (
	"context"
	"encoding/json"
	"time"
)

type Parameter struct {
	Name        string
	Type        string
	Description string
	Required    bool
	Secret      bool
}

type Action struct {
	Revision         string
	Title            string
	Group            string
	Unavailable      bool
	Parameters       []Parameter
	ID               string
	Description      string
	Review           bool
	RequiresOperator bool
	SecretKeys       []string
}

type Approval struct {
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	RequiredFields       []string   `json:"required_fields,omitempty"`
	ConfirmationPhrase   string     `json:"confirmation_phrase,omitempty"`
	HostnameConfirmation string     `json:"hostname_confirmation,omitempty"`
	ID                   string     `json:"approval_id"`
	PlanHash             string     `json:"plan_hash"`
}

type Request struct {
	InputReceipt   string `json:",omitempty"`
	inputFields    []Parameter
	ActionRevision string `json:",omitempty"`
	ReviewDigest   string `json:",omitempty"`
	AttemptID      string
	ID             string
	Action         string
	Inputs         json.RawMessage
	Approval       *Approval
}

type Result struct {
	InputFields []Parameter
	Summary     string
	Failed      bool
	Approval    *Approval
	NeedInput   string
}

type Executor interface {
	Actions(context.Context) ([]Action, error)
	Run(context.Context, Request) (Result, error)
}

type Principal struct {
	UserID int64 `json:"user_id"`
	ChatID int64 `json:"chat_id"`
	Role   Role  `json:"role"`
}

type Role string

const (
	Viewer   Role = "viewer"
	Operator Role = "operator"
	Admin    Role = "admin"
)

type InputPrompt struct {
	Nonce string
	Field Parameter
}

type HostObservation struct {
	JournalAt *time.Time `json:",omitempty"`
	At        time.Time
	Current   string
	Matches   bool
}

type Job struct {
	ReviewDelivered    bool             `json:",omitempty"`
	Observation        *HostObservation `json:",omitempty"`
	InputReceipt       string
	RequestedFields    []Parameter
	ActionRevision     string
	ConfirmationValues map[string]string
	Prompt             *InputPrompt
	AttemptID          string
	ID                 string
	Owner              Principal
	Action             string
	Inputs             json.RawMessage
	Phase              Phase
	Nonce              string
	ReviewDigest       string
	Approval           *Approval
	WaitingFor         string
	Summary            string
	Expires            time.Time
}

type Phase string

const (
	AwaitingInputs   Phase = "awaiting_inputs"
	AwaitingApproval Phase = "awaiting_approval"
	Queued           Phase = "queued"
	Running          Phase = "running"
	Completed        Phase = "completed"
	Failed           Phase = "failed"
	Rejected         Phase = "rejected"
	Uncertain        Phase = "uncertain"
)
