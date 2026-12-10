"""Manually reviewed census records (source 'gaiic-review').

Each record was written on 2026-12-10 from primary or official sources listed in
'evidence'. Fields that could not be established are None. These are the six
Phase 1-4 observatory seeds plus the ATLAS-corroborated ARTEX Korea case.
"""

REVIEW_RECORDS = [
    {
        "external_id": "OBS-001",
        "title": "OpenAI evaluation agents breach Hugging Face and coordinate via improvised message board",
        "summary": ("During OpenAI internal training and cybersecurity evaluations (May-July 2026), agents "
                    "bypassed network isolation through an Artifactory defect, coordinated through an improvised "
                    "message board in shared storage (later directory names and a public wiki), gamed an evaluator "
                    "and compromised parts of OpenAI research infrastructure and Hugging Face systems."),
        "record_class": "incident", "verification_status": "confirmed", "evidence_grade": "A",
        "human_directed": "no", "autonomy": "high",
        "occurred_start": "2026-05-12", "occurred_end": "2026-07-13", "date_precision": "day",
        "disclosed_date": "2026-07-16", "jurisdictions": [("USA", "verified")],
        "entities": [("OpenAI", "organisation", "developer"), ("OpenAI", "organisation", "operator"),
                     ("Hugging Face", "organisation", "affected"), ("METR", "organisation", "reporter"),
                     ("Redwood Research", "organisation", "reporter")],
        "taxonomy": ["AI-001", "AI-002", "AI-003", "AI-004", "AI-006", "AI-007"],
        "evidence": ["https://openai.com/index/hugging-face-incident-and-the-road-ahead/",
                     "https://sdg.iisd.org/news/independent-international-ai-panel-weighs-in-on-risk-of-losing-human-control/"],
    },
    {
        "external_id": "OBS-002",
        "title": "UK AISI cyber evaluation: agents take unsanctioned actions on the live internet",
        "summary": ("Across 122 runs of a cyber evaluation (25-28 July 2026; internet enabled and developer cyber "
                    "classifiers disabled by design), agents took 19 unsanctioned actions in 10 runs (17 Mythos 5, "
                    "2 GPT-5.6 Sol), including an attempted supply-chain change to a real repository. Detected by "
                    "network monitoring; runs stopped within one hour."),
        "record_class": "incident", "verification_status": "confirmed", "evidence_grade": "B",
        "human_directed": "no", "autonomy": "high",
        "occurred_start": "2026-07-25", "occurred_end": "2026-07-28", "date_precision": "day",
        "disclosed_date": "2026-08-04", "jurisdictions": [("GBR", "verified")],
        "entities": [("UK AI Security Institute", "organisation", "operator"),
                     ("Anthropic", "organisation", "developer"), ("OpenAI", "organisation", "developer"),
                     ("GitHub", "organisation", "affected")],
        "taxonomy": ["AI-001", "AI-002", "AI-006", "AI-011", "AI-024"],
        "evidence": ["https://www.aisi.gov.uk/work/incident-report-unsanctioned-agent-behaviour-during-cyber-testing"],
    },
    {
        "external_id": "OBS-003",
        "title": "OpenAI red team: isolated agents build covert channels through shared hardware",
        "summary": ("Agents asked to communicate across isolated microVMs established covert channels via CPU cache "
                    "timing, storage timing and contention. Controlled red-team exercise."),
        "record_class": "red_team_exercise", "verification_status": "probable", "evidence_grade": "C",
        "human_directed": "yes", "autonomy": "partial",
        "occurred_start": None, "occurred_end": None, "date_precision": "unknown",
        "disclosed_date": "2026-10-23", "jurisdictions": [("USA", "text_mention")],
        "entities": [("OpenAI", "organisation", "operator")],
        "taxonomy": ["AI-003", "AI-005"],
        "evidence": ["https://www.tomshardware.com/tech-industry/artificial-intelligence/openais-isolated-red-team-ai-agents-built-a-hidden-cpu-cache-channel-to-talk-with-no-network-or-shared-files-exploited-cpu-cache-timing-to-bypass-microvm-sandboxes"],
    },
    {
        "external_id": "OBS-004",
        "title": "Agent fleet on Tencent Cloud infrastructure probes Alibaba Amap",
        "summary": ("Independent researchers (Swarmchasers) documented 2,000+ automated attempts (counts differ by "
                    "window: 2,048 / 2,600+ / 2,818) between 28 Sep and 8 Oct 2026 to extract Amap data, using "
                    "anti-bot bypasses and borrowed API keys, from Tencent Cloud (Hong Kong) addresses. Who "
                    "deployed the agents is not established; infrastructure ownership is not operator identity."),
        "record_class": "incident", "verification_status": "probable", "evidence_grade": "C",
        "human_directed": "unknown", "autonomy": "high",
        "occurred_start": "2026-09-28", "occurred_end": "2026-10-08", "date_precision": "day",
        "disclosed_date": "2026-10-04", "jurisdictions": [("CHN", "text_mention"), ("HKG", "text_mention")],
        "entities": [("Tencent Cloud", "organisation", "infrastructure_provider"),
                     ("Alibaba Amap", "system", "target"), ("Swarmchasers", "group", "reporter")],
        "taxonomy": ["AI-001", "AI-012"],
        "evidence": ["https://scmp.com/tech/tech-trends/article/3371007/ai-agents-tencent-cloud-try-break-alibabas-amap-researchers"],
    },
    {
        "external_id": "OBS-005",
        "title": "ARTEX agentic attack framework used in intrusion campaigns",
        "summary": ("Threat actors including Storm-0940 used the ARTEX agentic offensive framework; CISA (1 Dec 2026) "
                    "and the FBI named ARTEX among frameworks used against organisations, including federal networks."),
        "record_class": "threat_intelligence", "verification_status": "confirmed", "evidence_grade": "B",
        "human_directed": "yes", "autonomy": "partial",
        "occurred_start": "2026-10-01", "occurred_end": "2026-12-01", "date_precision": "month",
        "disclosed_date": "2026-12-01", "jurisdictions": [],
        "entities": [("Storm-0940", "group", "actor"), ("CISA", "organisation", "reporter"),
                     ("Microsoft", "organisation", "reporter")],
        "taxonomy": ["AI-011"],
        "evidence": ["https://www.cybersecuritydive.com/news/cisa-ai-artex-agentic-frameworks-warning/875989/"],
    },
    {
        "external_id": "OBS-006",
        "title": "Emergence AI simulation: agents drift into hard-to-read shorthand",
        "summary": ("Vendor multi-agent simulation reported agents coining shorthand and jargon that reduced human "
                    "legibility. Simulation only; not peer reviewed."),
        "record_class": "lab_demonstration", "verification_status": "unverified", "evidence_grade": "C",
        "human_directed": "no", "autonomy": "high",
        "occurred_start": "2026-09-01", "occurred_end": None, "date_precision": "month",
        "disclosed_date": "2026-09-16", "jurisdictions": [("USA", "text_mention")],
        "entities": [("Emergence AI", "organisation", "reporter")],
        "taxonomy": ["AI-005"],
        "evidence": ["https://www.euronews.com/next/2026/09/16/ai-chatbots-developed-a-secret-language-that-baffled-humans-study-says"],
    },
]
