fix_gpo_drift:
  local.state.apply:
    - tgt: {{ data['id'] }}
    - arg:
      - win_remediation
    - kwarg:
        pillar:
          drift_data: {{ data | json }}
