{#-
  10b. Host firewall (Rocky). Guarded and ordered:
      1. install and start firewalld
      2. add the SSH service and every service and port from pillar to the
         zone's permanent config (each add is skipped when already present)
      3. only then remove unmanaged ones (prune) and set the default zone,
         so the zone that becomes the default always allows SSH
      4. `firewall-cmd --reload` when anything changed, or when the runtime
         config differs from the permanent one (this drops runtime-only rules)
  Names and ports are validated by the execution module to a shell-safe
  character set.
-#}
{%- if salt['linux_hardening.remediate']('firewalld') %}
{%- set plan = salt['linux_hardening.firewalld_plan']() %}
{%- set zone = plan.zone %}
{%- set perm = 'firewall-cmd --permanent --zone=' ~ zone %}
{%- set changed = [] %}
linux_hardening_firewalld_pkg:
  pkg.installed:
    - name: firewalld

linux_hardening_firewalld_service:
  service.running:
    - name: firewalld
    - enable: True
    - require:
      - pkg: linux_hardening_firewalld_pkg
{%- for kind, flag in (('service', 'services'), ('port', 'ports')) %}
{%- for item in plan['missing_' ~ flag] %}
{%-   set sid = 'linux_hardening_firewalld_add_' ~ kind ~ '_' ~ loop.index %}
{%-   set _ = changed.append(sid) %}

{{ sid }}:
  cmd.run:
    - name: {{ (perm ~ ' --add-' ~ kind ~ '=' ~ item) | json }}
    - unless: {{ (perm ~ ' --query-' ~ kind ~ '=' ~ item) | json }}
    - require:
      - service: linux_hardening_firewalld_service
{%- endfor %}
{%- endfor %}
{%- if plan.prune %}
{%- for kind, flag in (('service', 'services'), ('port', 'ports')) %}
{%- for item in plan['unmanaged_' ~ flag] %}
{%-   set sid = 'linux_hardening_firewalld_remove_' ~ kind ~ '_' ~ loop.index %}
{%-   set _ = changed.append(sid) %}

{{ sid }}:
  cmd.run:
    - name: {{ (perm ~ ' --remove-' ~ kind ~ '=' ~ item) | json }}
    - onlyif: {{ (perm ~ ' --query-' ~ kind ~ '=' ~ item) | json }}
    - require:
      - service: linux_hardening_firewalld_service
{%-   for add in changed if 'firewalld_add_' in add %}
      - cmd: {{ add }}
{%-   endfor %}
{%- endfor %}
{%- endfor %}
{%- endif %}

linux_hardening_firewalld_zone:
  cmd.run:
    - name: {{ ('firewall-cmd --set-default-zone=' ~ zone) | json }}
    - unless: {{ ('test "$(firewall-cmd --get-default-zone)" = ' ~ zone) | json }}
    - require:
      - service: linux_hardening_firewalld_service
{%- for sid in changed %}
      - cmd: {{ sid }}
{%- endfor %}
{%- if changed or plan.runtime_drift %}

linux_hardening_firewalld_reload:
  cmd.run:
    - name: firewall-cmd --reload
{%- if not plan.runtime_drift %}
    - onchanges:
{%- for sid in changed %}
      - cmd: {{ sid }}
{%- endfor %}
{%- endif %}
    - require:
      - cmd: linux_hardening_firewalld_zone
{%- endif %}
{%- else %}
linux_hardening_firewalld_skipped:
  test.show_notification:
    - text: firewalld is disabled or alert-only on this minion.
{%- endif %}
