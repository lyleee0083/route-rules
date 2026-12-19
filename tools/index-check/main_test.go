package main

import "testing"

func TestValidatePolicyPriorityRequiresGlobalActionOrderAndPort123(t *testing.T) {
	policy := policyMap{
		Precedence:            []string{"global-ipv6-reject", "all-source-reject", "all-source-direct", "all-source-proxy", "default-proxy"},
		ActionPriority:        []string{"reject", "direct", "proxy"},
		DestinationPortDirect: []uint16{123},
	}
	if err := validatePolicyPriority(policy); err != nil {
		t.Fatalf("validatePolicyPriority() rejected the required policy: %v", err)
	}

	policy.ActionPriority = []string{"reject,direct,proxy"}
	if validatePolicyPriority(policy) == nil {
		t.Fatal("accepted a single joined priority string")
	}
	policy.ActionPriority = []string{"reject", "direct", "proxy"}
	policy.DestinationPortDirect = []uint16{53}
	if validatePolicyPriority(policy) == nil {
		t.Fatal("accepted wrong destination port")
	}
	policy.DestinationPortDirect = []uint16{123}
	policy.Precedence = []string{"global-ipv6-reject", "custom-direct", "upstream-reject", "default-proxy"}
	if err := validatePolicyPriority(policy); err == nil {
		t.Fatal("validatePolicyPriority() accepted source precedence that puts direct before all rejects")
	}
}
