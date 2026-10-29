"""Evidence-bounded, deterministic ATT&CK screening for archived SentinelScope alerts.

Uses only checksummed GRAPH provider attributes exported from the actual Kaggle
pipeline. These are derived investigation inputs, NOT all exact model features.
This screening creates NO new observations and NEVER confirms an incident.
"""
from __future__ import annotations
from math import isfinite

# MITRE ATT&CK Enterprise technique names and URLs, checked 2026-10-29.
# https://attack.mitre.org/techniques/T1110/
# https://attack.mitre.org/techniques/T1078/
CATALOG = {
    "T1110": {
        "technique_id": "T1110", "name": "Brute Force", "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1078": {
        "technique_id": "T1078", "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Stealth",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
}


def _number(attrs: dict, key: str) -> float | None:
    """Do not invent a zero when the exported attribute is absent."""
    if key not in attrs or isinstance(attrs[key], bool):
        return None
    try:
        value = float(attrs[key])
    except (TypeError, ValueError):
        return None
    return value if isfinite(value) and value >= 0 else None


def _pretty(value: float | None) -> str:
    if value is None:
        return 'unavailable'
    return str(int(value)) if value.is_integer() else format(value, '.3g')


def build_attack_assessment(records: list[dict]) -> dict:
    """Screen exact-scope derived observations; mapping is a possibility, not detection.

    Thresholds below are transparent, exploratory screening heuristics: neither
    learned model parameters nor empirically validated attack-classification limits.
    """
    graph = next((r for r in records if r.get('provider') == 'GRAPH'), None)
    if graph is None:
        return {
            'basis': 'NO_MATCHED_GRAPH_RECORD', 'incident_confirmed': False,
            'techniques': [], 'observations': [],
            'verification_steps': ['Retrieve the matching historical authentication record before assessing a technique.'],
            'prevention_steps': ['Maintain multifactor authentication and least-privilege access.'],
            'limitations': ['No exact user–computer–hour graph evidence was available; no technique can be supported.'],
            'simulated_evidence': False,
        }
    values = graph.get('observed_values') or {}
    if not isinstance(values, dict):
        values = {}
    ref = graph['evidence_id']
    auth = _number(values, 'auth_count')
    fails = _number(values, 'failed_auth_count')
    successes = _number(values, 'successful_auth_count')
    failure_rate = _number(values, 'failure_rate')
    deviation = _number(values, 'ueba_deviation_score')
    sources = _number(values, 'unique_sources')
    observations = []
    for key, label in [
        ('auth_count','Authentication events'),
        ('failed_auth_count','Failed authentications'),
        ('successful_auth_count','Successful authentications'),
        ('failure_rate','Failure rate'),
        ('ueba_deviation_score','UEBA deviation'),
        ('unique_sources','Unique source computers'),
    ]:
        measured = _number(values, key)
        if measured is not None:
            observations.append({
                'field': key, 'label':label, 'value':measured,
                'evidence_ref': ref, 'scope':'Exact user–computer–hour graph record',
            })
    techniques = []

    if fails is not None and fails > 0:
        pronounced = fails >= 5 and (failure_rate is None or failure_rate >= 0.5)
        techniques.append({
            **CATALOG['T1110'],
            'status': 'EVIDENCE_SIGNAL_TO_INVESTIGATE' if pronounced else 'WEAK_SIGNAL_ONLY',
            'basis': (
                f'The matched user–computer–hour interaction has {_pretty(fails)} failed authentication events'
                + (f' of {_pretty(auth)} total authentication events' if auth is not None else '')
                + (f' (failure rate {_pretty(failure_rate * 100)}%)' if failure_rate is not None else '')
                + '. Repeated authentication failures may warrant checking for password-guessing activity.'
            ),
            'uncertainty': 'Failures do not establish repeated password guesses, attacker intent, attempt order, or credential stuffing. Raw authentication sequences are not available here.',
            'evidence_fields': ['failed_auth_count'] + (['auth_count'] if auth is not None else []) + (['failure_rate'] if failure_rate is not None else []),
            'evidence_refs': [ref],
            'confirmed': False,
        })

    if successes is not None and successes > 0:
        behaviour_signal = deviation is not None and deviation >= 2.0
        techniques.append({
            **CATALOG['T1078'],
            'status': 'BEHAVIOURAL_SIGNAL_TO_INVESTIGATE' if behaviour_signal else 'CONDITIONAL_SCENARIO_ONLY',
            'basis': (
                f'The matched interaction has {_pretty(successes)} successful authentication events'
                + (f' and a derived UEBA deviation score of {_pretty(deviation)}' if deviation is not None else '')
                + (f' across {_pretty(sources)} observed source computers' if sources is not None else '')
                + '. This is a possible account-use scenario to check, not evidence that an attacker controlled the account.'
            ),
            'uncertainty': 'A successful login is ordinarily benign. The available aggregate does not identify account compromise, identity abuse, device ownership, or unauthorized use.',
            'evidence_fields': ['successful_auth_count'] + (['ueba_deviation_score'] if deviation is not None else []) + (['unique_sources'] if sources is not None else []),
            'evidence_refs': [ref],
            'confirmed': False,
        })

    if not techniques:
        # Every alert has an ATT&CK consideration, but NEVER fabricate positive signals.
        techniques.append({
            **CATALOG['T1078'], 'status': 'NOT_SUPPORTED_BY_AVAILABLE_ATTRIBUTES',
            'basis': 'The archived alert represents an authentication-related user–computer interaction, but the exported counts do not establish successful credential use or suspicious authentication failures.',
            'uncertainty': 'This is a threat-model reference only. There is no evidence here to support attribution to the technique.',
            'evidence_fields': ['auth_count'] if auth is not None else [],
            'evidence_refs': [ref], 'confirmed': False,
        })

    specific_failures = any(t['technique_id']=='T1110' for t in techniques)
    specific_successes = any(t['technique_id']=='T1078' and t['status']=='BEHAVIOURAL_SIGNAL_TO_INVESTIGATE' for t in techniques)
    checks = [
        'If the alert merits investigation, compare raw authentication event times, accounts, source devices, destinations and outcomes to the exported aggregate; this archive cannot verify event ordering.',
        'Compare activity with the legitimate user’s normal authorized access and maintenance schedule before treating deviation as malicious.',
    ]
    controls = [
        'Use multifactor authentication and least-privilege account permissions; review anomalous sign-ins through existing identity monitoring.',
    ]
    if specific_failures:
        checks.insert(0, 'Check raw failed-logon sequences for repeated credential attempts; validate whether the failures were followed by account access.')
        controls.append('Apply appropriate sign-in rate limits and account-lockout protections with safeguards against denial-of-service lockouts.')
    if specific_successes:
        checks.append('Verify whether the unusual authentication behaviour belongs to the user or an authorized administrator before escalating.')
    return {
        'basis':'EXACT_MATCHED_GRAPH_PROVIDER_ATTRIBUTES',
        'scope':'User–computer interaction in one historical hourly aggregation interval',
        'techniques': techniques,
        'observations': observations,
        'verification_steps': checks,
        'prevention_steps': controls,
        'limitations': [
            'MITRE ATT&CK mappings are conditional screening hypotheses, not observed attack techniques or confirmed incidents.',
            'Five failed attempts and UEBA deviation >= 2 are transparent exploratory screening rules, not model-training thresholds or validated detection limits.',
            'Process, DNS and network aggregate counts alone cannot establish malware execution, command-and-control, exfiltration, remote-services use or account discovery.',
            'Values originate in exported processed records; no new observations were simulated or added to the training data.',
        ],
        'simulated_evidence': False,
        'incident_confirmed':False,
        'graph_evidence_ref':ref,
    }
