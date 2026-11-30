{#-
  10. Host firewall. Guarded and ordered:
      1. add the SSH rule and the outbound rule to the Salt master first
      2. ufw_guard fails unless both are present in `ufw show added`
      3. only then delete unmanaged rules (prune), change defaults, enable
  Every step after the guard requires it, so a failed rule add stops the
  firewall from being enabled. Rules are validated by the execution module
  to a shell-safe character set.
-#}
{%- if salt['linux_hardening.remediate']('ufw') %}
{%- set plan = salt['linux_hardening.ufw_plan']() %}
{%- set guard = [] %}
{%- for rule in plan.required %}
{%-   set _ = guard.append("printf '%s\\n' \"$added\" | grep -qxF 'ufw " ~ rule ~ "'") %}
{%- endfor %}
linux_hardening_ufw_pkg:
  pkg.installed:
    - name: ufw
{%- for rule in plan.missing %}

linux_hardening_ufw_add_{{ loop.index }}:
  cmd.run:
    - name: ufw {{ rule }}
    - require:
      - pkg: linux_hardening_ufw_pkg
    - require_in:
      - cmd: linux_hardening_ufw_guard
{%- endfor %}

linux_hardening_ufw_guard:
  cmd.run:
    - name: {{ "echo 'refusing to change ufw: the SSH or Salt master allow rule is missing' >&2; exit 1" | json }}
    - unless: {{ ('added=$(ufw show added) && ' ~ (guard | join(' && ') if guard else 'true')) | json }}
    - require:
      - pkg: linux_hardening_ufw_pkg
{%- if plan.prune %}
{%- for rule in plan.unmanaged %}

linux_hardening_ufw_delete_{{ loop.index }}:
  cmd.run:
    - name: ufw --force delete {{ rule }}
    - require:
      - cmd: linux_hardening_ufw_guard
{%- endfor %}
{%- endif %}
{%- for direction, policy in plan.defaults.items() %}

linux_hardening_ufw_default_{{ direction }}:
  cmd.run:
    - name: ufw default {{ policy }} {{ direction }}
    - require:
      - cmd: linux_hardening_ufw_guard
    - require_in:
      - cmd: linux_hardening_ufw_enable
{%- endfor %}

linux_hardening_ufw_enable:
  cmd.run:
    - name: ufw --force enable
    - unless: {{ "ufw status | grep -qx 'Status: active'" | json }}
    - require:
      - cmd: linux_hardening_ufw_guard
{%- else %}
linux_hardening_ufw_skipped:
  test.show_notification:
    - text: ufw is disabled or alert-only on this minion (Kubernetes nodes are excluded in pillar).
{%- endif %}
