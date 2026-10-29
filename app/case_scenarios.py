"""Illustrative case interpretation for a few archived, fully-contextualised CRITICAL cases.

IMPORTANT: This module does not generate events, counts, model features, labels, facts
about attacker behaviour, or any new evidence. It describes a strictly hypothetical
scenario using ONLY existing, checksum-verified, matching GRAPH provider attributes.
The distinction protects academic integrity and dataset provenance.
"""
from __future__ import annotations
from math import isfinite

# Deliberately selected distinct archived users whose CRITICAL cases have all five
# exported context records. These are presentation case studies, NOT detector outputs.
# The runtime will refuse a study if its input assertions cease to hold.
EXAMPLE_CASE_IDS = frozenset({
    'D2-206-101-423',
    'D2-206-78-2140',
    'D2-325-97-2250',
    'D2-41-59-2345',
    'D2-127-98-2345',
    'D2-137-35-2250',
    'D2-127-95-2250',
    'D2-130-60-1493',
})

# Approved real GRAPH derived attributes only, already present in the Kaggle export.
# Not all are direct GraphSAGE node training columns: the final 38-feature node
# matrix derives aggregated feature transformations from them.
ALLOWED_FIELDS = (
    'auth_count', 'failed_auth_count', 'successful_auth_count', 'failure_rate',
    'ueba_deviation_score', 'unique_sources', 'unique_destinations',
    'process_event_count', 'unique_processes', 'network_activity',
    'dns_query_count',
)

def _nonnegative(value):
    if isinstance(value, bool): return None
    try: v=float(value)
    except (ValueError, TypeError): return None
    return v if isfinite(v) and v>=0 else None


def build_illustrative_scenario(alert: dict, records: list[dict], missing_contexts: list[str], saved_critical_case: bool) -> dict | None:
    """Return an explicitly hypothetical narrative only when exact evidence supports it.

    The narrative's malicious interpretation is simulated, but its numeric
    observations are not. No raw event sequence is made up or inferred.
    """
    if not saved_critical_case or alert.get('priority')!='CRITICAL' or alert.get('alert_id') not in EXAMPLE_CASE_IDS:
        return None
    if missing_contexts or len(records)!=5:
        return None
    graph=next((r for r in records if r.get('provider')=='GRAPH'),None)
    if not graph or graph.get('source_verification')!='EXPORTED_DERIVED_RECORD_SHA256_VALIDATED':
        return None
    vals=graph.get('observed_values',{})
    if not isinstance(vals,dict):return None
    auth=_nonnegative(vals.get('auth_count'))
    succ=_nonnegative(vals.get('successful_auth_count'))
    fail=_nonnegative(vals.get('failed_auth_count'))
    rate=_nonnegative(vals.get('failure_rate'))
    if any(v is None for v in (auth,succ,fail,rate)) or succ<1 or auth<=0:
        return None
    # Aggregate outcome consistency: never construct a story from contradictory data.
    if abs(auth-(succ+fail))>0.000001 or abs(rate-(fail/auth))>0.000001:
        return None
    rank=_nonnegative(alert.get('priority_score'))
    if rank is None or rank < 0.80:
        return None
    observed=[]
    for name in ALLOWED_FIELDS:
        if name in vals and _nonnegative(vals[name]) is not None:
            observed.append({'attribute':name, 'value':vals[name], 'source_ref':graph['evidence_id'],
                             'provenance':'OBSERVED_EXPORTED_AGGREGATE'})
    if not observed:
        return None
    return {
        'scenario_kind':'HYPOTHETICAL_THREAT_INTERPRETATION',
        'simulated_interpretation':True,
        'simulated_observations_created':False,
        'independently_verified_raw_events':False,
        'incident_confirmed':False,
        'title':'Illustrative account-use scenario (not a verified attack)',
        'observed_evidence_ref':graph['evidence_id'],
        'observed_attributes':observed,
        'observed_context_count':len(records),
        'saved_priority_score':alert['priority_score'],
        'possible_technique':{'id':'T1078','name':'Valid Accounts','url':'https://attack.mitre.org/techniques/T1078/'},
        'scenario_text':(
            'Hypothetical example only: if one or more of these recorded successful authentications '
            'had been performed without the account owner\'s authorization, investigators could '
            'consider misuse of valid credentials. The export does NOT show whether the logins '
            'were authorized or malicious.'
        ),
        'supported_reason':(
            'This example uses the matched hourly user–computer GRAPH record. Its authentication '
            'counts and failure rate reconcile mathematically; all five processed source contexts '
            'are available. The archived CRITICAL priority follows the saved context-aware '
            'ranking score, not an established incident or attack probability.'
        ),
        'unknowns':[
            'Whether any successful authentication was unauthorized',
            'Exact order and timestamps of individual authentication events',
            'The real actor, credentials used, and asset ownership',
            'Whether any malware, lateral movement or data theft occurred',
        ],
        'verification':[
            'Retrieve original authentication event rows for the user, destination and historical interval.',
            'Verify authorized usage, account owner and asset access policy before asserting an incident.',
            'Correlate original process and network records; aggregate activity counts cannot prove an attack.',
        ],
        'recommended_controls':[
            'Require multifactor authentication where available and enforce least-privilege access.',
            'Monitor anomalous sign-ins and investigate verified unauthorized access promptly.',
        ],
        'scope_warning':(
            'Observed values are derived GRAPH aggregates; hypothetical attacker interpretation is '
            'SIMULATED for teaching. This section is NOT evidence of a real attacker. '
            'No fake events or new model-training features have been created.'
        ),
    }
