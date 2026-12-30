package workgraph

import (
	"sort"

	"github.com/itsjustayush/MACAW/core/collaboration"
	"github.com/itsjustayush/MACAW/core/protocol"
)

// Edge matches schemas/v0.1/work-graph-node.schema.json edges.
type Edge struct {
	EdgeType     string         `json:"edge_type"`
	TargetNodeID string         `json:"target_node_id"`
	Metadata     map[string]any `json:"metadata,omitempty"`
}

// Node matches schemas/v0.1/work-graph-node.schema.json.
type Node struct {
	NodeID    string         `json:"node_id"`
	NodeType  string         `json:"node_type"`
	ProjectID string         `json:"project_id"`
	Label     string         `json:"label"`
	Status    string         `json:"status,omitempty"`
	RefID     string         `json:"ref_id,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Edges     []Edge         `json:"edges"`
}

// Graph is a deterministic projection over tasks, agents, deliverables, and conflicts.
type Graph struct {
	ProjectID string `json:"project_id,omitempty"`
	Nodes     []Node `json:"nodes"`
}

// Project builds a Work Graph deterministically from tracked TaskRecords, AgentCards, and ConflictEntries.
func Project(projectID string, tasks []collaboration.TaskRecord, agents []protocol.AgentCard, conflicts []protocol.ConflictEntry) Graph {
	nodes := make(map[string]*Node)
	ensure := func(id, ntype, proj, label, status, refID string) *Node {
		if n, ok := nodes[id]; ok {
			if status != "" {
				n.Status = status
			}
			return n
		}
		n := &Node{
			NodeID:    id,
			NodeType:  ntype,
			ProjectID: proj,
			Label:     label,
			Status:    status,
			RefID:     refID,
			Edges:     []Edge{},
		}
		nodes[id] = n
		return n
	}

	if projectID != "" {
		ensure("wg_project_"+projectID, "project", projectID, projectID, "active", projectID)
	}

	for _, a := range agents {
		proj := projectID
		if proj == "" {
			proj = "global"
		}
		n := ensure("wg_agent_"+a.AgentID, "agent", proj, a.DisplayName, a.Status, a.AgentID)
		n.Metadata = map[string]any{"capabilities": a.Capabilities}
	}

	for _, tr := range tasks {
		c := tr.Contract
		if projectID != "" && c.ProjectID != projectID {
			continue
		}
		ensure("wg_project_"+c.ProjectID, "project", c.ProjectID, c.ProjectID, "active", c.ProjectID)
		tn := ensure("wg_task_"+c.ContractID, "task", c.ProjectID, c.Objective, tr.State, c.ContractID)
		tn.Metadata = map[string]any{
			"allowed_paths":  c.AllowedPaths,
			"assigned_agent": c.AssignedAgent,
		}
		an := ensure("wg_agent_"+c.AssignedAgent, "agent", c.ProjectID, c.AssignedAgent, "", c.AssignedAgent)
		tn.Edges = append(tn.Edges, Edge{EdgeType: "assigned_to", TargetNodeID: an.NodeID})
		an.Edges = append(an.Edges, Edge{EdgeType: "owns", TargetNodeID: tn.NodeID})

		for _, dep := range c.Dependencies {
			tn.Edges = append(tn.Edges, Edge{EdgeType: "depends_on", TargetNodeID: "wg_task_" + dep})
		}
		for _, ctxRef := range c.ContextRefs {
			rn := ensure("wg_res_"+ctxRef, "resource", c.ProjectID, ctxRef, "", ctxRef)
			tn.Edges = append(tn.Edges, Edge{EdgeType: "references", TargetNodeID: rn.NodeID})
		}
		for _, d := range c.Deliverables {
			dn := ensure("wg_deliv_"+d.DeliverableID, "deliverable", c.ProjectID, d.Name, tr.State, d.DeliverableID)
			tn.Edges = append(tn.Edges, Edge{EdgeType: "produces", TargetNodeID: dn.NodeID})
		}
	}

	for _, cf := range conflicts {
		if projectID != "" && cf.ScopeID != projectID {
			continue
		}
		status := "open"
		if cf.Resolved {
			status = "resolved"
		}
		cn := ensure("wg_conflict_"+cf.ConflictID, "conflict", cf.ScopeID, cf.Summary, status, cf.ConflictID)
		cn.Metadata = map[string]any{"kind": cf.Kind, "policy": cf.Policy, "resolution_note": cf.ResolutionNote}
		for _, ref := range cf.Refs {
			if _, ok := nodes["wg_task_"+ref]; ok {
				cn.Edges = append(cn.Edges, Edge{EdgeType: "blocks", TargetNodeID: "wg_task_" + ref})
			} else {
				cn.Edges = append(cn.Edges, Edge{EdgeType: "conflicts_with", TargetNodeID: "wg_res_" + ref})
			}
		}
	}

	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return Graph{
		ProjectID: projectID,
		Nodes:     out,
	}
}
