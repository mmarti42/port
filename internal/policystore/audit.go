package policystore

import (
	"github.com/mmarti42/port/internal/audit"
	"github.com/mmarti42/port/internal/model"
)

// WithoutAudit gives planning probes the same decisions and audit flags as the
// executing query while reserving the actual event for execution.
func (v View) WithoutAudit() View {
	v.skipAudit = true
	v.auditGroup = nil
	return v
}

// BeginAudit keeps related authorization results in one RangerAuthzAuditHandler.
// Complete the operation by calling the returned function. Nested scopes reuse
// the outer handler, just like authorizeMulti reuses it for each subrequest.
func (v View) BeginAudit() (View, func()) {
	if v.skipAudit || v.state == nil || v.auditGroup != nil || v.state.options.Audit == nil {
		return v, func() {}
	}
	v.auditGroup = audit.NewGroup(v.state.options.Audit)
	return v, v.auditGroup.Close
}

func (v View) recordAudit(req model.AccessRequest, result model.AccessResult, zone string) {
	if v.skipAudit || !result.IsAudited || v.state.options.Audit == nil {
		return
	}
	v, finish := v.BeginAudit()
	defer finish()
	if !v.auditGroup.Accepting() {
		return
	}
	doc := v.state.policySource
	app := v.state.options.AuditAppType
	if app == "" {
		app = doc.ServiceDef.Name
	}
	event := audit.Create(doc.ServiceName, doc.ServiceDef.ID, doc.ServiceDef.Resources, req, result, zone, app)
	v.auditGroup.Process(event, result.IsAccessDetermined)
}
