"""Offline checks for sanitized Elasticsearch 8.13 alert-reader evidence."""

import re

from tools.elasticsearch import ALIAS, FIELDS
from tools.security import require


def verify_alert_readiness(version, alias_targets, mappings, privileges):
    """Validate collected evidence without opening any connections.

    alias_targets lists the exact alias's concrete indices. mappings maps
    each of those names to the two extracted field mapping definitions.
    privileges is the candidate reader's effective privileges response.
    """
    require(type(version) is str and re.fullmatch(r'8\.13\.[0-9]+', version), 'ES_VERSION_UNSUPPORTED')
    require(type(alias_targets) is list and alias_targets and
            all(type(name) is str and re.fullmatch(r'\.internal\.alerts-security\.alerts-default-[0-9]+', name)
                for name in alias_targets) and len(set(alias_targets)) == len(alias_targets),
            'ALERT_ALIAS_UNVERIFIED')
    require(type(mappings) is dict and mappings.keys() == set(alias_targets), 'ALERT_SORT_MAPPING_UNVERIFIED')
    sort_fields = {FIELDS['timestamp']: 'date', FIELDS['alert_id']: 'keyword'}
    for fields in mappings.values():
        require(type(fields) is dict and fields.keys() == sort_fields.keys(), 'ALERT_SORT_MAPPING_UNVERIFIED')
        for name, kind in sort_fields.items():
            mapping = fields[name]
            require(type(mapping) is dict and mapping.get('type') == kind and
                    mapping.get('doc_values', True) is True, 'ALERT_SORT_MAPPING_UNVERIFIED')

    required = {'cluster', 'global', 'indices', 'applications', 'run_as'}
    require(type(privileges) is dict and required <= privileges.keys() <= required | {'remote_indices'} and
            all(privileges[key] == [] for key in privileges.keys() - {'indices'}) and
            privileges['indices'] == [{'names': [ALIAS], 'privileges': ['read'], 'allow_restricted_indices': False}],
            'ALERT_PRIVILEGES_UNVERIFIED')
