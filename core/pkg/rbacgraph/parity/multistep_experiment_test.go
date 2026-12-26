//go:build rbacparity

package parity

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestReferenceCreateEscalateAndBindNewClusterRole(t *testing.T) {
	ref := startReference(t)
	requirePinnedVersion(t, ref.version)

	ctx := context.Background()
	const namespace = "create-clusterrole-parity"
	const targetName = "new-elevated-role"
	if _, err := ref.admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespace},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating Namespace: %v", err)
	}
	if _, err := ref.admin.CoreV1().ServiceAccounts(namespace).Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "attacker", Namespace: namespace},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating attacker ServiceAccount: %v", err)
	}

	grants := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "create-escalate-bind"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, Verbs: []string{"create"}},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, Verbs: []string{"escalate"}},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, Verbs: []string{"bind"}, ResourceNames: []string{targetName}},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterrolebindings"}, Verbs: []string{"create"}},
		},
	}
	if _, err := ref.admin.RbacV1().ClusterRoles().Create(ctx, grants, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating grant ClusterRole: %v", err)
	}
	if _, err := ref.admin.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "create-escalate-bind"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: grants.Name},
		Subjects: []rbacv1.Subject{{
			Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "attacker",
		}},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("binding grant ClusterRole: %v", err)
	}

	attacker := ref.as(t, ServiceAccountRef{Namespace: namespace, Name: "attacker"})
	_, err := attacker.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: targetName},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"},
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("attacker creating elevated ClusterRole: %v", err)
	}

	// This must be a real create, not a dry run: the binding references the
	// ClusterRole created by the preceding request.
	_, err = attacker.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "bind-new-elevated-role"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: targetName},
		Subjects: []rbacv1.Subject{{
			Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "attacker",
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("attacker binding the new elevated ClusterRole: %v", err)
	}
}

func TestReferenceCreateClusterRoleRejectsNameRestrictedEscalate(t *testing.T) {
	ref := startReference(t)
	requirePinnedVersion(t, ref.version)

	ctx := context.Background()
	const namespace = "restricted-escalate-parity"
	const targetName = "restricted-elevated-role"

	if _, err := ref.admin.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespace},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating Namespace: %v", err)
	}
	if _, err := ref.admin.CoreV1().ServiceAccounts(namespace).Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "attacker", Namespace: namespace},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating attacker ServiceAccount: %v", err)
	}

	grants := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "restricted-create-escalate-bind"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterroles"}, Verbs: []string{"create"}},
			{
				APIGroups:     []string{rbacv1.GroupName},
				Resources:     []string{"clusterroles"},
				Verbs:         []string{"escalate"},
				ResourceNames: []string{targetName},
			},
			{
				APIGroups:     []string{rbacv1.GroupName},
				Resources:     []string{"clusterroles"},
				Verbs:         []string{"bind"},
				ResourceNames: []string{targetName},
			},
			{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"clusterrolebindings"}, Verbs: []string{"create"}},
		},
	}
	if _, err := ref.admin.RbacV1().ClusterRoles().Create(ctx, grants, metav1.CreateOptions{}); err != nil {
		t.Fatalf("creating grant ClusterRole: %v", err)
	}
	if _, err := ref.admin.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "restricted-create-escalate-bind"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: grants.Name},
		Subjects: []rbacv1.Subject{{
			Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "attacker",
		}},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("binding grant ClusterRole: %v", err)
	}

	attacker := ref.as(t, ServiceAccountRef{Namespace: namespace, Name: "attacker"})
	_, err := attacker.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: targetName},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"},
		}},
	}, metav1.CreateOptions{})
	if !apierrors.IsForbidden(err) {
		t.Fatalf("creating ClusterRole error = %v, want Forbidden authorization denial", err)
	}
}
