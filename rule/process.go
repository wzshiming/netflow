package rule

// Process returns the rules a Handler still decides the flows of a capture by, in their order, once the system took what it can decide alone: the rules the process has to match, as Kernel and Routes return what the system matches. captured is the Captured of the Handler.
//
// With captured, the system matches the rules of Kernel: it lets through and rejects the traffic of the rules that sniff nothing itself, and captures the rest. The process has rules to match only when a rule sniffs, or names the flows of the rules it captures; it hands every flow to Capture otherwise, and Process returns nil. The rules that sniff nothing and let the traffic through or reject it before the first rule that sniffs are left out, the traffic they match never reaches the process; those after it are not, the traffic of a rule that sniffs, which the system captures, may be theirs.
//
// Without captured, the system takes the traffic by its destination address, as the Routes of a TUN do, and the process matches all the rest. A rule that lets through all the traffic to its destinations before the first rule that captures or rejects is left out, their traffic is routed by no route; so are the rules after the last rule that captures or rejects, the process lets through what no rule matches all the same. Process returns nil when no rule captures or rejects.
func Process(rules []Rule, captured bool) []Rule {
	if captured {
		return processCaptured(rules)
	}
	last := -1
	for i, r := range rules {
		if r.Action.Captures() {
			last = i
		}
	}
	var kept []Rule
	capturing := false
	for _, r := range rules[:last+1] {
		capturing = capturing || r.Action.Captures()
		if !capturing && r.passesAll() {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// processCaptured is Process of a capture whose system matches the rules of Kernel.
func processCaptured(rules []Rule) []Rule {
	needed := false
	for _, r := range rules {
		if r.Sniffs() || r.Name != "" && r.Action == Capture {
			needed = true
		}
	}
	if !needed {
		return nil
	}
	var kept []Rule
	sniffing := false
	for _, r := range rules {
		sniffing = sniffing || r.Sniffs()
		if !sniffing && r.Action != Capture {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}
