package main

import "testing"

func TestConfigValidateSourceRollback(t *testing.T) {
	cfg := config{CommerceDisabled: true, SourcePolicyFile: "/operator/policy"}
	if cfg.validate() == nil {
		t.Fatal("routes without durable schema guard")
	}
	cfg.SourceSchemaRequired = "true"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	cfg.SourcePolicyFile = ""
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	cfg.SourceSchemaRequired = "false"
	if cfg.validate() == nil {
		t.Fatal("guard explicitly disabled")
	}
}
