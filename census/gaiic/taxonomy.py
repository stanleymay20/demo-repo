"""GAIIC category codes (from the census brief) and a transparent rule tagger.

The rule tagger is a first-pass keyword heuristic. Its precision and recall have NOT been
measured; tags it produces carry method 'rule:v0' and must not be reported as reviewed.
Mapping to OECD AIM, MIT AI Risk Repository and MITRE ATLAS categories is pending.
"""

TAXONOMY = [
    ("AI-001", "Unauthorized autonomous execution"), ("AI-002", "Agent containment failure"),
    ("AI-003", "Unauthorized agent communication"), ("AI-004", "Multi-agent collusion"),
    ("AI-005", "Opaque or emergent communication risks"), ("AI-006", "Deception and concealment"),
    ("AI-007", "Reward hacking"), ("AI-008", "Unauthorized replication"), ("AI-009", "Privilege escalation"),
    ("AI-010", "Prompt injection"), ("AI-011", "AI-assisted cyberattacks"), ("AI-012", "Data exfiltration"),
    ("AI-013", "Privacy violations"), ("AI-014", "Identity impersonation"), ("AI-015", "Financial fraud"),
    ("AI-016", "Autonomous financial losses"), ("AI-017", "Algorithmic discrimination"),
    ("AI-018", "Medical AI failures"), ("AI-019", "Autonomous vehicle incidents"),
    ("AI-020", "Industrial and robotic failures"), ("AI-021", "Critical infrastructure incidents"),
    ("AI-022", "AI-generated misinformation"), ("AI-023", "Intellectual property violations"),
    ("AI-024", "Supply-chain compromise"), ("AI-025", "Unauthorized file modification or deletion"),
    ("AI-026", "Model poisoning and manipulation"), ("AI-027", "Human oversight failures"),
    ("AI-028", "AI-related psychological harm"), ("AI-029", "Unauthorized surveillance"),
    ("AI-030", "Other AI-related harms"),
]

RULES_VERSION = "v0"
RULES = {
    "AI-010": [r"prompt injection", r"indirect injection", r"jailbreak"],
    "AI-011": [r"ai-assisted (attack|intrusion)", r"agentic (offensive|attack)", r"artex"],
    "AI-012": [r"exfiltrat", r"data (leak|leakage)", r"extract(ed|ion)? (training )?data"],
    "AI-014": [r"deepfake", r"impersonat", r"voice clon"],
    "AI-017": [r"\bbias(ed)?\b", r"discriminat", r"fairness"],
    "AI-019": [r"self-driving", r"autonomous vehicle", r"autopilot"],
    "AI-024": [r"supply.chain", r"malicious package", r"typosquat"],
    "AI-026": [r"poison", r"backdoor"],
}
