package main

deny contains msg if {
	input.kind == "Deployment"
	c := input.spec.template.spec.containers[_]
	c.securityContext.privileged == true
	msg := sprintf("الحاوية %s شغالة بـ privileged — خطر على المضيف", [c.name])
}
