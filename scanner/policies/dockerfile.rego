package main

deny contains msg if {
	input[i].Cmd == "from"
	val := input[i].Value
	endswith(val[0], ":latest")
	msg := "Dockerfile بيستخدم وسم latest — ثبّت إصدار محدد"
}
