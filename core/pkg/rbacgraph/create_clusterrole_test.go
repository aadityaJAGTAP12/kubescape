package rbacgraph

import (
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func createClusterRoleTestRules() []ScopedRule {
	return []ScopedRule{
		{Rule: rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"create"}, nil)},
		{Rule: rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"escalate"}, nil)},
		{Rule: rule([]string{rbacv1.GroupName}, []string{"clusterroles"}, []string{"bind"}, nil)},
		{Rule: rule([]string{rbacv1.GroupName}, []string{"clusterrolebindings"}, []string{"create"}, nil)},
	}
}

func createClusterRoleTestEdges(rules []ScopedRule, existing ...rbacv1.ClusterRole) []EscalationEdge {
	idx := NewIndex(nil, existing, nil, nil, nil)
	subject := sa("experiment", "attacker")
	return idx.DirectEscalationEdgesForPrimitive(subject, rules, PrimitiveCreateClusterRole)
}

func removeCreateClusterRoleTestGrant(rules []ScopedRule, resource, verb string) []ScopedRule {
	out := make([]ScopedRule, 0, len(rules)-1)
	removed := false
	for _, scoped := range rules {
		if !removed && ruleGrants(scoped.Rule, rbacv1.GroupName, resource, verb) {
			removed = true
			continue
		}
		out = append(out, scoped)
	}
	if !removed {
		panic("requested grant not found")
	}
	return out
}

func setCreateClusterRoleTestResourceNames(rules []ScopedRule, resource, verb string, names []string) []ScopedRule {
	out := append([]ScopedRule(nil), rules...)
	for i := range out {
		if ruleGrants(out[i].Rule, rbacv1.GroupName, resource, verb) {
			out[i].Rule.ResourceNames = append([]string(nil), names...)
		}
	}
	return out
}

func TestAnalyzeEscalation_CreateEscalateAndBindNewClusterRoleReachesClusterAdmin(t *testing.T) {
	rules := createClusterRoleTestRules()
	grantRules := make([]rbacv1.PolicyRule, len(rules))
	for i := range rules {
		grantRules[i] = rules[i].Rule
	}
	attackerRole := clusterRole("attacker-initial-permissions", grantRules...)

	idx := NewIndex(
		nil,
		[]rbacv1.ClusterRole{attackerRole},
		nil,
		[]rbacv1.ClusterRoleBinding{
			clusterRoleBinding(
				"attacker-initial-binding",
				"attacker-initial-permissions",
				saSubject("experiment", "attacker"),
			),
		},
		nil,
	)

	result := idx.AnalyzeEscalation(sa("experiment", "attacker"))

	if result.Truncated {
		t.Fatal("analysis was truncated; cannot evaluate expected escalation")
	}

	if !result.ClusterAdmin {
		t.Errorf("ClusterAdmin = false, want true")
	}
	foundPrimitive := false
	for _, finding := range result.Unbounded {
		foundPrimitive = foundPrimitive || finding.Edge.Primitive == PrimitiveCreateClusterRole
	}
	if !foundPrimitive {
		t.Errorf("Unbounded = %+v, want the create-clusterrole primitive", result.Unbounded)
	}
	if result.ClusterAdminPath == nil || len(result.ClusterAdminPath.Edges) == 0 ||
		result.ClusterAdminPath.Edges[len(result.ClusterAdminPath.Edges)-1].Primitive != PrimitiveCreateClusterRole {
		t.Errorf("ClusterAdminPath = %+v, want create-clusterrole as the confirming edge", result.ClusterAdminPath)
	}
}

func TestCreateClusterRoleEdgesRequireAllClusterScopedPermissions(t *testing.T) {
	base := createClusterRoleTestRules()
	tests := []struct {
		name  string
		rules []ScopedRule
	}{
		{"missing create clusterroles", removeCreateClusterRoleTestGrant(base, "clusterroles", "create")},
		{"missing escalate clusterroles", removeCreateClusterRoleTestGrant(base, "clusterroles", "escalate")},
		{"missing bind clusterroles", removeCreateClusterRoleTestGrant(base, "clusterroles", "bind")},
		{"missing create clusterrolebindings", removeCreateClusterRoleTestGrant(base, "clusterrolebindings", "create")},
	}
	namespaced := append([]ScopedRule(nil), base...)
	for i := range namespaced {
		namespaced[i].Namespace = "experiment"
	}
	tests = append(tests, struct {
		name  string
		rules []ScopedRule
	}{"all grants are namespace-scoped", namespaced})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if edges := createClusterRoleTestEdges(tt.rules); len(edges) != 0 {
				t.Fatalf("create-clusterrole edges = %+v, want none", edges)
			}
		})
	}
}

func TestCreateClusterRoleEdgesHonorResourceNames(t *testing.T) {
	base := createClusterRoleTestRules()
	tests := []struct {
		name  string
		rules []ScopedRule
	}{
		{
			name:  "create restricted to a real name",
			rules: setCreateClusterRoleTestResourceNames(base, "clusterroles", "create", []string{"created-role"}),
		},
		{
			name:  "escalate restricted to a real name",
			rules: setCreateClusterRoleTestResourceNames(base, "clusterroles", "escalate", []string{"created-role"}),
		},
		{
			name:  "clusterrolebinding create restricted to a real name",
			rules: setCreateClusterRoleTestResourceNames(base, "clusterrolebindings", "create", []string{"binding"}),
		},
		{
			name:  "bind has no valid ClusterRole name",
			rules: setCreateClusterRoleTestResourceNames(base, "clusterroles", "bind", []string{"", ".", "..", "not/a/name", "has%percent"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if edges := createClusterRoleTestEdges(tt.rules); len(edges) != 0 {
				t.Fatalf("create-clusterrole edges = %+v, want none", edges)
			}
		})
	}

	t.Run("name-restricted bind can name a new valid ClusterRole", func(t *testing.T) {
		rules := setCreateClusterRoleTestResourceNames(base, "clusterroles", "bind", []string{"created-role"})
		edges := createClusterRoleTestEdges(rules)
		if len(edges) != 1 || edges[0].Primitive != PrimitiveCreateClusterRole || !edges[0].Unbounded || !edges[0].PermissionsUnconfirmed {
			t.Fatalf("create-clusterrole edges = %+v, want one unconfirmed unbounded edge", edges)
		}
	})

	t.Run("resourceNames star is a literal ClusterRole name", func(t *testing.T) {
		rules := setCreateClusterRoleTestResourceNames(base, "clusterroles", "bind", []string{"*"})
		if edges := createClusterRoleTestEdges(rules); len(edges) != 1 {
			t.Fatalf("create-clusterrole edges = %+v, want the unused literal name *", edges)
		}
		if edges := createClusterRoleTestEdges(rules, clusterRole("another-role")); len(edges) != 1 {
			t.Fatalf("create-clusterrole edges = %+v, want * to remain available when another name exists", edges)
		}
		if edges := createClusterRoleTestEdges(rules, clusterRole("*")); len(edges) != 0 {
			t.Fatalf("create-clusterrole edges = %+v, want none because only the literal name * is allowed and it already exists", edges)
		}
	})

	t.Run("path-segment-valid non-DNS name can be bound", func(t *testing.T) {
		rules := setCreateClusterRoleTestResourceNames(base, "clusterroles", "bind", []string{"sha256:ABCDEF012345@ABCDEF012345"})
		if edges := createClusterRoleTestEdges(rules); len(edges) != 1 {
			t.Fatalf("create-clusterrole edges = %+v, want one edge for a valid RBAC path-segment name", edges)
		}
	})

	t.Run("name-restricted bind cannot create over an existing role", func(t *testing.T) {
		rules := setCreateClusterRoleTestResourceNames(base, "clusterroles", "bind", []string{"already-exists"})
		if edges := createClusterRoleTestEdges(rules, clusterRole("already-exists")); len(edges) != 0 {
			t.Fatalf("create-clusterrole edges = %+v, want none", edges)
		}
	})

	t.Run("empty request name is matched literally", func(t *testing.T) {
		rules := base
		rules = setCreateClusterRoleTestResourceNames(rules, "clusterroles", "create", []string{""})
		rules = setCreateClusterRoleTestResourceNames(rules, "clusterroles", "escalate", []string{""})
		rules = setCreateClusterRoleTestResourceNames(rules, "clusterrolebindings", "create", []string{""})
		if edges := createClusterRoleTestEdges(rules); len(edges) != 1 {
			t.Fatalf("create-clusterrole edges = %+v, want one edge for empty-name collection requests", edges)
		}
	})
}

func TestCreateClusterRolePrimitiveBounded(t *testing.T) {
	rules := createClusterRoleTestRules()
	idx := NewIndex(nil, nil, nil, nil, nil)
	subject := sa("experiment", "attacker")

	edges, truncated := idx.DirectEscalationEdgesForPrimitiveBounded(
		subject, rules, PrimitiveCreateClusterRole, 256,
	)
	if truncated || len(edges) != 1 || edges[0].Primitive != PrimitiveCreateClusterRole || !edges[0].Unbounded {
		t.Fatalf("adequate budget = (%+v, truncated=%t), want one confirmed edge", edges, truncated)
	}

	edges, truncated = idx.DirectEscalationEdgesForPrimitiveBounded(
		subject, rules, PrimitiveCreateClusterRole, 1,
	)
	if !truncated || len(edges) != 0 {
		t.Fatalf("insufficient budget = (%+v, truncated=%t), want no edges and truncation", edges, truncated)
	}
}
