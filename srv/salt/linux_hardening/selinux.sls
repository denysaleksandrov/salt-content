{#-
  8b. SELinux (Rocky). Put the live mode and /etc/selinux/config back to the
  pillar mode. Both fixes are skipped when SELinux is disabled in the kernel:
  turning it on needs a relabel and a reboot, so the beacon raises an alert
  and nothing is changed here. Use alert_only while a host is still being
  cleaned up in permissive mode.
-#}
{%- set plan = salt['linux_hardening.selinux_plan']() %}
{%- if salt['linux_hardening.remediate']('selinux') and (plan.set_runtime or plan.set_config) %}
{%- if plan.set_config %}
linux_hardening_selinux_config:
  file.replace:
    - name: /etc/selinux/config
    - pattern: '^[ \t]*SELINUX[ \t]*=.*$'
    - repl: {{ ('SELINUX=' ~ plan.mode) | json }}
    - append_if_not_found: True
{%- endif %}
{%- if plan.set_runtime %}

linux_hardening_selinux_runtime:
  cmd.run:
    - name: setenforce {{ 1 if plan.mode == 'enforcing' else 0 }}
    - unless: test "$(getenforce)" = {{ plan.mode | capitalize }}
{%- endif %}
{%- else %}
linux_hardening_selinux_nothing:
  test.show_notification:
    - text: SELinux already matches pillar, is disabled in the kernel (needs a relabel and reboot), or the check is disabled or alert-only.
{%- endif %}
