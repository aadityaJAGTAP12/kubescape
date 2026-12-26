package rbacgraph

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestCreateClusterRoleNamedAndApplyRoutes(t *testing.T) {
	rule := func(resource string, names []string, verbs ...string) ScopedRule {
		return ScopedRule{Rule: rbacv1.PolicyRule{
			APIGroups:     []string{rbacv1.GroupName},
			Resources:     []string{resource},
			ResourceNames: names,
			Verbs:         verbs,
		}}
	}
	target := []string{"target"}
	anyBinding := rule("clusterrolebindings", nil, "create")

	tests := []struct {
		name            string
		rules           []ScopedRule
		wantEdges       int
		wantUnconfirmed bool
	}{
		{
			name: "server-side apply with every grant named",
			rules: []ScopedRule{
				rule("clusterroles", target, "create", "patch", "escalate", "bind"),
				rule("clusterrolebindings", target, "create", "patch"),
			},
			wantEdges:       1,
			wantUnconfirmed: true,
		},
		{
			name: "named grants without patch on clusterroles",
			rules: []ScopedRule{
				rule("clusterroles", target, "create", "escalate", "bind"),
				rule("clusterrolebindings", target, "create", "patch"),
			},
			wantEdges: 0,
		},
		{
			name: "uncollected bind name is not confirmed",
			rules: []ScopedRule{
				rule("clusterroles", nil, "create", "escalate"),
				rule("clusterroles", target, "bind"),
				anyBinding,
			},
			wantEdges:       1,
			wantUnconfirmed: true,
		},
		{
			name: "name comes only from escalate and bind",
			rules: []ScopedRule{
				rule("clusterroles", nil, "create", "patch"),
				rule("clusterroles", target, "escalate", "bind"),
				anyBinding,
			},
			wantEdges:       1,
			wantUnconfirmed: true,
		},
		{
			name: "binding created through named apply",
			rules: []ScopedRule{
				rule("clusterroles", nil, "create", "escalate", "bind"),
				rule("clusterrolebindings", target, "create", "patch"),
			},
			wantEdges: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			edges := createClusterRoleTestEdges(tt.rules)
			if len(edges) != tt.wantEdges {
				t.Fatalf("edges = %+v, want %d", edges, tt.wantEdges)
			}
			if tt.wantEdges == 1 && edges[0].PermissionsUnconfirmed != tt.wantUnconfirmed {
				t.Fatalf("PermissionsUnconfirmed = %t, want %t", edges[0].PermissionsUnconfirmed, tt.wantUnconfirmed)
			}
		})
	}
}
