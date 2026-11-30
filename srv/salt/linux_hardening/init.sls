{#-
  Every check enabled for this minion. Use it to bootstrap a host, or as a
  manual backstop. The reactor applies single checks, not this file.
-#}
{%- set checks = salt['linux_hardening.enabled_checks']() %}
{%- if checks %}
include:
{%- for check in checks %}
  - linux_hardening.{{ check }}
{%- endfor %}
{%- else %}
linux_hardening_no_checks:
  test.show_notification:
    - text: No checks are enabled in pillar linux_hardening:checks.
{%- endif %}
