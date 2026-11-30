{% set drift = salt['pillar.get']('drift_data', {}) %}

remediate_registry_drift:
  reg.present:
    - name: {{ drift.get('hive') }}\{{ drift.get('key') }}
    - vname: {{ drift.get('vname') }}
    - vdata: {{ drift.get('expected') }}
    - vtype: {{ drift.get('vtype', 'REG_DWORD') }} # Defaults to DWORD if not specified
