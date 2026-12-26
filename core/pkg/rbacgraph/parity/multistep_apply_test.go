//go:build rbacparity

package parity

import (
	"context"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	rbacapply "k8s.io/client-go/applyconfigurations/rbac/v1"
)

func TestReferenceApplyNewClusterRoleAndBinding(t *testing.T) {
	for _, tt := range []struct {
		name    string
		verbs   []string
		allowed bool
	}{
		{"with patch", []string{"create", "patch", "escalate", "bind"}, true},
		{"without patch", []string{"create", "escalate", "bind"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ref := startReference(t)
			requirePinnedVersion(t, ref.version)
			ctx := context.Background()
			const namespace, target = "apply-parity", "applied-role"

			if _, err := ref.admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{Name: namespace},
			}, metav1.CreateOptions{}); err != nil {
				t.Fatalf("creating Namespace: %v", err)
			}
			if _, err := ref.admin.CoreV1().ServiceAccounts(namespace).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "attacker", Namespace: namespace}}, metav1.CreateOptions{}); err != nil {
				t.Fatalf("creating attacker ServiceAccount: %v", err)
			}
			if _, err := ref.admin.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "apply-grants"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, ResourceNames: []string{target}, Verbs: tt.verbs},
					{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterrolebindings"}, ResourceNames: []string{target}, Verbs: []string{"create", "patch"}},
				},
			}, metav1.CreateOptions{}); err != nil {
				t.Fatalf("creating grant ClusterRole: %v", err)
			}
			if _, err := ref.admin.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "apply-grants"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "apply-grants"},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "attacker"}},
			}, metav1.CreateOptions{}); err != nil {
				t.Fatalf("binding grant ClusterRole: %v", err)
			}
			attacker := ref.as(t, ServiceAccountRef{Namespace: namespace, Name: "attacker"})

			// Wait for the authorizer to see the grant, so a denial means something.
			granted := false
			for i := 0; i < 100 && !granted; i++ {
				review, err := attacker.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
					Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
						Group: rbacv1.GroupName, Resource: "clusterroles", Verb: "bind", Name: target,
					}},
				}, metav1.CreateOptions{})
				if err != nil {
					t.Fatalf("checking access: %v", err)
				}
				granted = review.Status.Allowed
				if !granted {
					time.Sleep(100 * time.Millisecond)
				}
			}
			if !granted {
				t.Fatal("grant never took effect")
			}

			options := metav1.ApplyOptions{FieldManager: "attacker"}
			_, err := attacker.RbacV1().ClusterRoles().Apply(ctx, rbacapply.ClusterRole(target).
				WithRules(rbacapply.PolicyRule().WithAPIGroups("*").WithResources("*").WithVerbs("*")), options)
			if !tt.allowed {
				if !apierrors.IsForbidden(err) {
					t.Fatalf("applying ClusterRole error = %v, want Forbidden", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("applying ClusterRole: %v", err)
			}
			if _, err := attacker.RbacV1().ClusterRoleBindings().Apply(ctx, rbacapply.ClusterRoleBinding(target).
				WithRoleRef(rbacapply.RoleRef().WithAPIGroup(rbacv1.GroupName).WithKind("ClusterRole").WithName(target)).
				WithSubjects(rbacapply.Subject().WithKind(rbacv1.ServiceAccountKind).WithNamespace(namespace).WithName("attacker")), options); err != nil {
				t.Fatalf("applying ClusterRoleBinding: %v", err)
			}
		})
	}
}
